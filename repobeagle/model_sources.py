"""Model source adapters (Hugging Face, ModelScope, OpenFace) and static model checks (T11).

Resolves a model/dataset/Space URI to an immutable commit, enumerates the exact
selected files and preserves configs, tokenizers, templates, shard maps, generation
settings and external references in a manifest. Git object IDs, LFS SHA-256 digests
and provider identities are kept distinct. Structural checks parse bounded headers
without loading any model or framework.
"""

from __future__ import annotations

import itertools
import math
import re
import struct
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .budgets import Budget
from .contracts import (
    ACTION_SET,
    Manifest,
    ManifestEntry,
    UnresolvedReference,
    resolve_selected_paths,
    selection_match,
)
from .fetch import _lfs_token
from .modelmeta import (
    GGUF_MAX_BYTES,
    parse_header,
    parse_safetensors,
)
from .transport import FetchPolicy, Transport, TransportError

REPO_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

SAFETENSORS_DTYPES = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
    "U16": 2,
    "I16": 2,
    "F16": 2,
    "BF16": 2,
    "U32": 4,
    "I32": 4,
    "F32": 4,
    "U64": 8,
    "I64": 8,
    "F64": 8,
}

# ggml tensor types: dtype id -> (elements per block, bytes per block). Metadata value
# types (string/array/bool/...) are not tensor types and are deliberately absent.
GGML_TENSOR_TYPES = {
    0: (1, 4),  # F32
    1: (1, 2),  # F16
    2: (32, 18),  # Q4_0
    3: (32, 20),  # Q4_1
    6: (32, 22),  # Q5_0
    7: (32, 24),  # Q5_1
    8: (32, 34),  # Q8_0
    9: (32, 36),  # Q8_1
    10: (256, 84),  # Q2_K
    11: (256, 110),  # Q3_K
    12: (256, 144),  # Q4_K
    13: (256, 176),  # Q5_K
    14: (256, 210),  # Q6_K
    15: (256, 292),  # Q8_K
    16: (256, 66),  # IQ2_XXS
    17: (256, 74),  # IQ2_XS
    18: (256, 98),  # IQ3_XXS
    19: (256, 50),  # IQ1_S
    20: (32, 18),  # IQ4_NL
    21: (256, 110),  # IQ3_S
    22: (256, 82),  # IQ2_S
    23: (256, 136),  # IQ4_XS
    24: (1, 1),  # I8
    25: (1, 2),  # I16
    26: (1, 4),  # I32
    27: (1, 8),  # I64
    28: (1, 8),  # F64
    29: (256, 56),  # IQ1_M
    30: (1, 2),  # BF16
    34: (256, 54),  # TQ1_0
    35: (256, 66),  # TQ2_0
}

ROLE_BY_NAME = (
    ("tokenizer", "tokenizer"),
    ("chat_template", "template"),
    ("template", "template"),
    ("generation_config", "generation-settings"),
    ("config", "config"),
    ("index", "shard-map"),
    ("adapter_config", "config"),
)


class ModelSourceError(RuntimeError):
    def __init__(self, code: str, message: str, *, unresolved: list[dict[str, Any]] | None = None):
        self.code = code
        self.unresolved = unresolved or []
        super().__init__(message)


@dataclass
class ModelRef:
    scheme: str
    repo_type: str
    owner: str
    name: str
    revision: str | None = None
    endpoint: str = ""
    uri: str = ""

    @property
    def repo_id(self) -> str:
        return f"{self.owner}/{self.name}"


def parse_model_uri(
    uri: str, *, revision: str | None = None, endpoint: str | None = None
) -> ModelRef:
    """Parse hf:// / huggingface:// / modelscope:// / openface:// into a typed reference."""
    if not isinstance(uri, str) or "://" not in uri:
        raise ModelSourceError("invalid_uri", f"not a model URI: {uri!r}")
    scheme, rest = uri.split("://", 1)
    scheme = scheme.lower()
    if scheme not in ("hf", "huggingface", "modelscope", "openface"):
        raise ModelSourceError("unsupported_scheme", f"unsupported model scheme {scheme!r}")
    parts = [p for p in rest.split("/") if p]
    repo_type = "model"
    if parts and parts[0].lower() in ("datasets", "dataset", "spaces", "space", "studios"):
        word = parts[0].lower()
        repo_type = (
            "dataset"
            if word in ("datasets", "dataset")
            else "space"
            if word in ("spaces", "space")
            else "studio"
        )
        parts = parts[1:]
    if len(parts) != 2:
        raise ModelSourceError("invalid_uri", "model URI must be scheme://owner/name")
    owner, name = parts
    if not REPO_ID_RE.fullmatch(f"{owner}/{name}"):
        raise ModelSourceError("invalid_repo_id", f"invalid model repository id {owner}/{name!r}")
    ep = endpoint or (
        "https://www.modelscope.ai" if scheme == "modelscope" else "https://huggingface.co"
    )
    u = urllib.parse.urlsplit(ep)
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        raise ModelSourceError(
            "invalid_endpoint", f"endpoint must be https without credentials: {ep!r}"
        )
    return ModelRef(
        scheme="hf" if scheme in ("hf", "huggingface", "openface") else scheme,
        repo_type=repo_type,
        owner=owner,
        name=name,
        revision=revision,
        endpoint=ep.rstrip("/"),
        uri=uri,
    )


@dataclass
class ModelFile:
    path: str
    size: int | None = None
    digest: str | None = None  # typed sha256:... (LFS) or git-sha1:... (git object)
    identity_kind: str = "unknown"  # lfs-sha256 | git-object | provider | unknown
    lfs: bool = False
    mode: int = 0o644
    provider_identity: str | None = None
    url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "digest": self.digest,
            "identity_kind": self.identity_kind,
            "lfs": self.lfs,
            "mode": self.mode,
            "provider_identity": self.provider_identity,
            "url": self.url,
        }


@dataclass
class ResolvedSnapshot:
    ref: ModelRef
    commit: str
    files: list[ModelFile]
    catalog_identity: str | None = None
    unresolved: list[dict[str, Any]] = field(default_factory=list)
    provider: str = "fake"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": {
                "scheme": self.ref.scheme,
                "repo_type": self.ref.repo_type,
                "owner": self.ref.owner,
                "name": self.ref.name,
                "revision": self.ref.revision,
                "endpoint": self.ref.endpoint,
            },
            "commit": self.commit,
            "catalog_identity": self.catalog_identity,
            "files": [f.to_dict() for f in sorted(self.files, key=lambda f: f.path)],
            "unresolved": self.unresolved,
            "provider": self.provider,
            "metadata": self.metadata,
        }


def _validate_rel_path(path: str) -> str:
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        raise ModelSourceError("invalid_path", f"unsafe model path {path!r}")
    if ".." in path.split("/"):
        raise ModelSourceError("invalid_path", f"unsafe model path {path!r}")
    if any(ord(c) < 32 for c in path):
        raise ModelSourceError("invalid_path", f"control character in model path {path!r}")
    return path


class ModelProvider:
    name = "base"

    def resolve(self, ref: ModelRef, budget: Budget | None = None) -> ResolvedSnapshot:
        raise NotImplementedError

    def file_url(self, snapshot: ResolvedSnapshot, f: ModelFile) -> str:
        raise NotImplementedError


class HFProvider(ModelProvider):
    name = "hf"

    def __init__(self, transport: Transport | None = None):
        self.transport = transport or Transport(
            FetchPolicy(deny_private=True, allow_http=False),
            credential_for=_lfs_token,
        )

    def _api_prefix(self, ref: ModelRef) -> str:
        kind = {"model": "models", "dataset": "datasets", "space": "spaces"}.get(
            ref.repo_type, "models"
        )
        return f"{ref.endpoint}/api/{kind}/{ref.owner}/{ref.name}"

    def resolve(self, ref: ModelRef, budget: Budget | None = None) -> ResolvedSnapshot:
        revision = ref.revision or "main"
        base = self._api_prefix(ref)
        try:
            rev_doc = self.transport.fetch_json(
                f"{base}/revision/{urllib.parse.quote(revision, safe='')}",
                max_bytes=2 * 1024 * 1024,
            )
        except TransportError as ex:
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED",
                f"cannot resolve revision {revision!r}: {ex}",
                unresolved=[
                    {
                        "reference": f"{ref.repo_id}@{revision}",
                        "reason": "CATALOG_IDENTITY_UNRESOLVED",
                        "affected_actions": ["download", "load", "execute"],
                    }
                ],
            ) from ex
        sha = str((rev_doc or {}).get("sha") or "").strip().lower()
        if not COMMIT_RE.fullmatch(sha):
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED",
                "provider returned no immutable commit id",
                unresolved=[
                    {
                        "reference": f"{ref.repo_id}@{revision}",
                        "reason": "missing immutable commit identity",
                        "affected_actions": ["download", "load", "execute"],
                    }
                ],
            )
        try:
            tree = self.transport.fetch_json(
                f"{base}/tree/{sha}?recursive=true&expand=false", max_bytes=8 * 1024 * 1024
            )
        except TransportError as ex:
            raise ModelSourceError("CATALOG_UNRESOLVED", f"cannot list tree: {ex}") from ex
        files: list[ModelFile] = []
        unresolved = []
        entries = tree if isinstance(tree, list) else (tree or {}).get("siblings") or []
        if not isinstance(entries, list):
            raise ModelSourceError("CATALOG_UNRESOLVED", "tree response is not a list")
        for e in entries:
            if not isinstance(e, Mapping):
                continue
            if e.get("type") == "directory":
                continue
            try:
                path = _validate_rel_path(str(e.get("path") or e.get("rfilename") or ""))
            except ModelSourceError as ex:
                unresolved.append(
                    {
                        "reference": str(e.get("path") or "?"),
                        "reason": ex.code,
                        "affected_actions": ["download"],
                    }
                )
                continue
            lfs = e["lfs"] if isinstance(e.get("lfs"), Mapping) else None
            size = e.get("size")
            if lfs and lfs.get("oid") and SHA256_RE.fullmatch(str(lfs["oid"]).lower()):
                digest = "sha256:" + str(lfs["oid"]).lower()
                kind = "lfs-sha256"
                lfs_flag = True
                if isinstance(lfs.get("size"), int):
                    size = lfs["size"]
            elif e.get("oid") and re.fullmatch(r"[0-9a-f]{40}", str(e["oid"]).lower()):
                digest = "git-sha1:" + str(e["oid"]).lower()
                kind = "git-object"
                lfs_flag = False
            else:
                digest = None
                kind = "unknown"
                lfs_flag = False
            files.append(
                ModelFile(
                    path=path,
                    size=size if isinstance(size, int) else None,
                    digest=digest,
                    identity_kind=kind,
                    lfs=lfs_flag,
                    provider_identity=str(e.get("oid") or "") or None,
                )
            )
        return ResolvedSnapshot(
            ref=ref,
            commit=sha,
            files=files,
            catalog_identity=sha,
            unresolved=unresolved,
            provider=self.name,
        )

    def file_url(self, snapshot: ResolvedSnapshot, f: ModelFile) -> str:
        if f.url:
            return f.url
        kind = {"model": "models", "dataset": "datasets", "space": "spaces"}.get(
            snapshot.ref.repo_type, "models"
        )
        return (
            f"{snapshot.ref.endpoint}/{'' if kind == 'models' else kind + '/'}{snapshot.ref.owner}/{snapshot.ref.name}/"
            f"resolve/{snapshot.commit}/{urllib.parse.quote(f.path, safe='/')}"
        )


class ModelScopeProvider(ModelProvider):
    name = "modelscope"

    def __init__(self, transport: Transport | None = None):
        self.transport = transport or Transport(
            FetchPolicy(deny_private=True, allow_http=False),
            credential_for=_lfs_token,
        )

    def resolve(self, ref: ModelRef, budget: Budget | None = None) -> ResolvedSnapshot:
        revision = ref.revision or "master"
        prefix = "datasets/" if ref.repo_type == "dataset" else ""
        api = f"{ref.endpoint}/api/v1/{prefix}{ref.owner}/{ref.name}"
        try:
            meta_doc = self.transport.fetch_json(
                f"{api}/repo?Revision={urllib.parse.quote(revision, safe='')}",
                max_bytes=4 * 1024 * 1024,
            )
            files_doc = self.transport.fetch_json(
                f"{api}/repo/files?Revision={urllib.parse.quote(revision, safe='')}&Recursive=true",
                max_bytes=8 * 1024 * 1024,
            )
        except TransportError as ex:
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED",
                f"ModelScope resolution failed: {ex}",
                unresolved=[
                    {
                        "reference": f"{ref.repo_id}@{revision}",
                        "reason": "CATALOG_IDENTITY_UNRESOLVED",
                        "affected_actions": ["download", "load", "execute"],
                    }
                ],
            ) from ex
        data = (meta_doc or {}).get("Data") if isinstance(meta_doc, Mapping) else None
        commit = str(
            (data or {}).get("CommitId")
            or (data or {}).get("Revision")
            or (meta_doc or {}).get("CommitId")
            or ""
        ).lower()
        if not COMMIT_RE.fullmatch(commit):
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED",
                "ModelScope returned no immutable commit id",
                unresolved=[
                    {
                        "reference": f"{ref.repo_id}@{revision}",
                        "reason": "missing immutable commit identity",
                        "affected_actions": ["download", "load", "execute"],
                    }
                ],
            )
        files_doc = (files_doc or {}).get("Data") if isinstance(files_doc, Mapping) else files_doc
        entries = files_doc.get("Files") if isinstance(files_doc, Mapping) else files_doc
        if not isinstance(entries, list):
            entries = []
        files = []
        for e in entries:
            if not isinstance(e, Mapping):
                continue
            if str(e.get("Type") or "file").lower() == "tree":
                continue
            path = _validate_rel_path(str(e.get("Path") or e.get("Name") or ""))
            sha256 = str(e.get("Sha256") or "").lower()
            git_id = str(e.get("GitId") or "").lower()
            if SHA256_RE.fullmatch(sha256):
                digest, kind = "sha256:" + sha256, "lfs-sha256"
            elif re.fullmatch(r"[0-9a-f]{40}", git_id):
                digest, kind = "git-sha1:" + git_id, "git-object"
            else:
                digest, kind = None, "unknown"
            files.append(
                ModelFile(
                    path=path,
                    size=int(e["Size"]) if isinstance(e.get("Size"), int) else None,
                    digest=digest,
                    identity_kind=kind,
                    lfs=kind == "lfs-sha256",
                    provider_identity=git_id or None,
                )
            )
        return ResolvedSnapshot(
            ref=ref,
            commit=commit,
            files=files,
            catalog_identity=commit,
            provider=self.name,
        )

    def file_url(self, snapshot: ResolvedSnapshot, f: ModelFile) -> str:
        prefix = "datasets/" if snapshot.ref.repo_type == "dataset" else ""
        return (
            f"{snapshot.ref.endpoint}/{prefix}{snapshot.ref.owner}/{snapshot.ref.name}/"
            f"resolve/{snapshot.commit}/{urllib.parse.quote(f.path, safe='/')}"
        )


class OpenFaceProvider(ModelProvider):
    """OpenFace catalog entries pin an upstream Hugging Face commit."""

    name = "openface"

    def __init__(self, catalog: str = "https://openface.ai", transport: Transport | None = None):
        self.catalog = catalog.rstrip("/")
        self.transport = transport or Transport(
            FetchPolicy(deny_private=True, allow_http=False), credential_for=_lfs_token
        )
        self._hf = HFProvider(self.transport)

    def resolve(self, ref: ModelRef, budget: Budget | None = None) -> ResolvedSnapshot:
        kind = "dataset" if ref.repo_type == "dataset" else "model"
        url = f"{self.catalog}/api/v1/repos/{kind}/{urllib.parse.quote(ref.repo_id, safe='/')}"
        try:
            doc = self.transport.fetch_json(url, max_bytes=2 * 1024 * 1024)
        except TransportError as ex:
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED",
                f"OpenFace catalog entry unavailable: {ex}",
                unresolved=[
                    {
                        "reference": ref.repo_id,
                        "reason": "missing catalog identity",
                        "affected_actions": ["download", "load", "execute"],
                    }
                ],
            ) from ex
        manifest = (doc or {}).get("manifest") if isinstance(doc, Mapping) else None
        if not isinstance(manifest, Mapping):
            raise ModelSourceError("CATALOG_IDENTITY_UNRESOLVED", "catalog entry has no manifest")
        if manifest.get("repo_id") != ref.repo_id or manifest.get("repo_type") != kind:
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED", "catalog entry does not match request"
            )
        revision = str(manifest.get("revision") or "").strip().lower()
        if not COMMIT_RE.fullmatch(revision):
            raise ModelSourceError(
                "CATALOG_IDENTITY_UNRESOLVED",
                "catalog revision is not an immutable commit",
                unresolved=[
                    {
                        "reference": ref.repo_id,
                        "reason": "invalid catalog revision",
                        "affected_actions": ["download", "load", "execute"],
                    }
                ],
            )
        pinned = ModelRef(
            scheme="hf",
            repo_type=kind,
            owner=ref.owner,
            name=ref.name,
            revision=revision,
            endpoint=ref.endpoint or "https://huggingface.co",
            uri=ref.uri,
        )
        snap = self._hf.resolve(pinned, budget)
        snap.provider = "openface"
        snap.catalog_identity = revision
        return snap

    def file_url(self, snapshot: ResolvedSnapshot, f: ModelFile) -> str:
        return self._hf.file_url(snapshot, f)


def role_for_path(path: str) -> str:
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    for needle, role in ROLE_BY_NAME:
        if needle in base:
            return role
    if low.endswith(
        (".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".ckpt", ".h5", ".keras", ".pb")
    ):
        return "weights"
    if low.endswith((".py", ".pyc", ".sh", ".so")):
        return "code"
    if low.endswith((".jinja", ".jinja2", ".tmpl")):
        return "template"
    if low.endswith((".md", ".txt", ".rst")):
        return "doc"
    if low.endswith(".json"):
        return "config"
    return "content"


def match_selection(path: str, patterns: list[str] | tuple[str, ...] | set[str]) -> bool:
    """Shared selection semantics: exact path, directory prefix, or explicit glob."""
    return selection_match(path, list(patterns or ()))


def build_model_manifest(
    snapshot: ResolvedSnapshot,
    *,
    provider: ModelProvider | None = None,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    selected_paths: list[str] | None = None,
) -> Manifest:
    """Create an exact manifest for a resolved model snapshot with role/shard validation."""
    raw_files = sorted(snapshot.files, key=lambda f: f.path)
    files = []
    seen_paths: set[str] = set()
    duplicate_paths: list[str] = []
    for f in raw_files:
        if f.path in seen_paths:
            duplicate_paths.append(f.path)
            continue
        seen_paths.add(f.path)
        files.append(f)
    patterns = list(selected_paths or []) + list(include or [])
    chosen = set(resolve_selected_paths([f.path for f in files], patterns, list(exclude or [])))
    files = [f for f in files if f.path in chosen]
    by_path = {f.path: f for f in files}
    unresolved: list[UnresolvedReference] = []
    for dup in sorted(set(duplicate_paths)):
        unresolved.append(
            UnresolvedReference(
                reference=dup,
                reason="duplicate path in provider listing",
                affected_actions=["download", "load", "execute"],
            )
        )
    for u in snapshot.unresolved:
        acts = [a for a in u.get("affected_actions") or [] if a in ACTION_SET]
        unresolved.append(
            UnresolvedReference(
                reference=str(u.get("reference") or ""),
                reason=str(u.get("reason") or "unresolved"),
                affected_actions=acts,
            )
        )
    entries = []
    for f in files:
        url = provider.file_url(snapshot, f) if provider is not None else f.url
        entries.append(
            ManifestEntry(
                path=f.path,
                type="file",
                role=role_for_path(f.path),
                size=f.size,
                mode=f.mode,
                digest=f.digest,
                digest_algorithm=(f.digest.split(":", 1)[0] if f.digest else "none"),
                source=f.identity_kind,
                verification_scope="full" if f.digest else "none",
                origin=snapshot.ref.endpoint,
                object_ref=url,
            )
        )
    # Shard map reconciliation (safetensors index files)
    for f in files:
        if f.path.lower().endswith(".index.json"):
            # The index content is not fetched here; the manifest records the reference
            # and the load check resolves it once bytes are staged.
            pass
    # External data / auto_map references from config.json are resolved when present.
    config = by_path.get("config.json")
    if config is not None and config.digest is None and not snapshot.catalog_identity:
        unresolved.append(
            UnresolvedReference(
                reference="config.json",
                reason="missing immutable catalog identity",
                affected_actions=["load", "execute"],
            )
        )
    # Missing tokenizer is an explicit gap for model repositories with a config.
    if (
        snapshot.ref.repo_type == "model"
        and "config.json" in by_path
        and not any("tokenizer" in f.path.lower() for f in files)
    ):
        unresolved.append(
            UnresolvedReference(
                reference="tokenizer",
                reason="no tokenizer files selected",
                affected_actions=["load"],
            )
        )
    # Custom code files are preserved; they are never executed during inspection.
    custom_code = [f.path for f in files if role_for_path(f.path) == "code"]
    manifest = Manifest(
        origin=f"{snapshot.ref.endpoint}/{snapshot.ref.owner}/{snapshot.ref.name}",
        target_id=snapshot.ref.repo_id,
        requested_ref=snapshot.ref.revision,
        requested_identity=snapshot.catalog_identity,
        resolved_revision=snapshot.commit,
        resolver=snapshot.provider,
        resolver_version="1",
        platform={"repo_type": snapshot.ref.repo_type},
        selection={
            "include": sorted(include or selected_paths or []),
            "exclude": sorted(exclude or []),
            "custom_code": custom_code,
        },
        entries=entries,
        dependencies=[],
        unresolved=unresolved,
    )
    return manifest


def reconcile_shard_map(
    manifest: Manifest, index_json: Mapping[str, Any], present_paths: list[str]
) -> dict[str, Any]:
    """Reconcile a safetensors weight_map against selected manifest paths."""
    weight_map = index_json.get("weight_map") if isinstance(index_json, Mapping) else None
    if not isinstance(weight_map, Mapping):
        return {
            "ok": False,
            "reason": "weight_map missing or invalid",
            "missing_shards": [],
            "unexpected_shards": [],
            "duplicate_bindings": [],
        }
    bound = sorted({str(v) for v in weight_map.values()})
    present = set(present_paths)
    expected = {e.path for e in manifest.entries}
    missing = [s for s in bound if s not in present]
    unexpected = sorted(
        p for p in present if p.lower().endswith(".safetensors") and p not in set(bound)
    )
    counts: dict[str, int] = {}
    for v in weight_map.values():
        counts[str(v)] = counts.get(str(v), 0) + 1
    duplicates = sorted(
        [{"shard": k, "tensors": v} for k, v in counts.items() if v > 1],
        key=lambda x: str(x["shard"]),
    )
    return {
        "ok": not missing and not unexpected,
        "missing_shards": missing,
        "unexpected_shards": unexpected,
        "duplicate_bindings": duplicates,
        "bound_shards": bound,
        "manifest_has": sorted(expected & set(bound)),
    }


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def _tensor_nbytes(dtype: int, dims: list[int]) -> int | None:
    """Byte size of one tensor, or None when the type is unknown or dims do not fit its block."""
    spec = GGML_TENSOR_TYPES.get(dtype)
    if spec is None:
        return None
    block, type_size = spec
    n = 1
    for d in dims:
        if d < 0 or d > 1 << 40:
            return None
        n *= d
    if block > 1:
        if n % block:
            return None
        n //= block
    return n * type_size


def inspect_gguf_structure(
    buf: bytes, declared_size: int | None = None, *, limit: int = GGUF_MAX_BYTES
) -> dict[str, Any]:
    """Bounded GGUF structure check: versions, counts, alignment, tensor spans, bounds."""
    checks: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    metadata, consumed, complete, error = parse_header(buf, limit)
    checks.append(
        {
            "id": "gguf-header",
            "status": "pass" if complete and not error else "fail" if error else "partial",
            "error": error,
        }
    )
    if error:
        return {
            "ok": False,
            "checks": checks,
            "gaps": [{"code": "gguf_header_error", "reason": error}],
            "metadata": metadata,
        }
    if not complete:
        return {
            "ok": False,
            "checks": checks,
            "gaps": [{"code": "gguf_header_incomplete"}],
            "metadata": metadata,
        }
    off = consumed
    try:
        # GGUF stores the tensor count once, in the header right after the version.
        tensor_count = _u64(buf, 8)
        if tensor_count > 100_000:
            raise ValueError(f"tensor count {tensor_count} exceeds 100000")
        tensors: list[dict[str, Any]] = []
        for _ in range(tensor_count):
            if off + 8 > len(buf):
                return {
                    "ok": False,
                    "checks": checks,
                    "gaps": [{"code": "gguf_tensor_info_truncated"}],
                    "metadata": metadata,
                }
            nlen = _u64(buf, off)
            off += 8
            if nlen > (1 << 20):
                raise ValueError(f"tensor name length {nlen} exceeds bound")
            if off + nlen + 4 > len(buf):
                return {
                    "ok": False,
                    "checks": checks,
                    "gaps": [{"code": "gguf_tensor_info_truncated"}],
                    "metadata": metadata,
                }
            name = buf[off : off + nlen].decode("utf-8", "replace")
            off += nlen
            n_dims = _u32(buf, off)
            off += 4
            if n_dims > 8:
                raise ValueError(f"tensor {name} has {n_dims} dims (max 8)")
            if off + 8 * n_dims + 4 + 8 > len(buf):
                return {
                    "ok": False,
                    "checks": checks,
                    "gaps": [{"code": "gguf_tensor_info_truncated"}],
                    "metadata": metadata,
                }
            dims = [_u64(buf, off + 8 * i) for i in range(n_dims)]
            off += 8 * n_dims
            dtype = _u32(buf, off)
            off += 4
            rel_offset = _u64(buf, off)
            off += 8
            tensors.append({"name": name, "dims": dims, "dtype": dtype, "offset": rel_offset})
        data_start = off
        alignment = metadata.get("general.alignment", 32)
        if (
            not isinstance(alignment, int)
            or isinstance(alignment, bool)
            or alignment <= 0
            or alignment & (alignment - 1)
        ):
            checks.append({"id": "gguf-alignment", "status": "fail", "alignment": alignment})
            gaps.append({"code": "gguf_invalid_alignment", "alignment": alignment})
            aligned_start = data_start
            alignment = 1
        else:
            checks.append({"id": "gguf-alignment", "status": "pass", "alignment": alignment})
            # The data section starts at the next alignment boundary after the tensor infos.
            aligned_start = (data_start + alignment - 1) // alignment * alignment
        spans = []
        for t in tensors:
            if t["dtype"] not in GGML_TENSOR_TYPES:
                gaps.append(
                    {
                        "code": "gguf_unsupported_tensor_type",
                        "tensor": t["name"],
                        "dtype": t["dtype"],
                    }
                )
                continue
            size = _tensor_nbytes(t["dtype"], t["dims"])
            if size is None:
                gaps.append(
                    {
                        "code": "gguf_tensor_size_mismatch",
                        "tensor": t["name"],
                        "dtype": t["dtype"],
                        "dims": t["dims"],
                    }
                )
                continue
            if alignment > 0 and t["offset"] % alignment:
                gaps.append(
                    {"code": "gguf_tensor_unaligned", "tensor": t["name"], "offset": t["offset"]}
                )
            start = aligned_start + t["offset"]
            end = start + size
            if declared_size is not None and end > declared_size:
                gaps.append(
                    {
                        "code": "gguf_tensor_out_of_bounds",
                        "tensor": t["name"],
                        "end": end,
                        "declared_size": declared_size,
                    }
                )
            spans.append((start, end, t["name"]))
        spans.sort()
        for (_s1, e1, n1), (s2, _e2, n2) in itertools.pairwise(spans):
            if s2 < e1:
                gaps.append({"code": "gguf_tensor_overlap", "first": n1, "second": n2})
        last_end = max((end for _s, end, _n in spans), default=aligned_start)
        aligned_end = (last_end + alignment - 1) // alignment * alignment
        if declared_size is not None and declared_size > aligned_end:
            gaps.append(
                {
                    "code": "gguf_trailing_bytes",
                    "offset": aligned_end,
                    "size": declared_size - aligned_end,
                }
            )
        checks.append(
            {
                "id": "gguf-tensors",
                "status": "pass"
                if not any(
                    g["code"].startswith("gguf_tensor_")
                    or g["code"] in ("gguf_unsupported_tensor_type", "gguf_trailing_bytes")
                    for g in gaps
                )
                else "fail",
                "count": tensor_count,
                "spans_checked": len(spans),
            }
        )
        split_count = metadata.get("split.count")
        split_no = metadata.get("split.no")
        if isinstance(split_count, int) and isinstance(split_no, int):
            checks.append(
                {
                    "id": "gguf-split",
                    "status": "pass" if 0 <= split_no < split_count else "fail",
                    "split_no": split_no,
                    "split_count": split_count,
                }
            )
            if not (0 <= split_no < split_count):
                gaps.append(
                    {
                        "code": "gguf_split_index_invalid",
                        "split_no": split_no,
                        "split_count": split_count,
                    }
                )
        ok = not gaps
        return {
            "ok": ok,
            "checks": checks,
            "gaps": gaps,
            "metadata": metadata,
            "tensor_count": tensor_count,
        }
    except (ValueError, struct.error) as ex:
        gaps.append({"code": "gguf_structure_error", "reason": str(ex)})
        return {"ok": False, "checks": checks, "gaps": gaps, "metadata": metadata}


def inspect_safetensors_structure(
    buf: bytes,
    declared_size: int | None = None,
    *,
    limit: int = GGUF_MAX_BYTES,
) -> dict[str, Any]:
    """Bounded safetensors structure check: duplicates, dtype, shape, ranges, ordering, bounds."""
    diagnostics: dict[str, Any] = {"duplicates": [], "nonstandard": [], "starts_with_brace": True}
    header, consumed, complete, error = parse_safetensors(buf, limit, diagnostics)
    checks: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    checks.append(
        {
            "id": "safetensors-header",
            "status": "pass" if complete and not error else "fail" if error else "partial",
            "error": error,
        }
    )
    if error or not complete:
        if error:
            gaps.append({"code": "safetensors_header_error", "reason": error})
        else:
            gaps.append({"code": "safetensors_header_incomplete"})
        return {"ok": False, "checks": checks, "gaps": gaps, "header": header}
    if diagnostics["duplicates"]:
        gaps.append({"code": "safetensors_duplicate_key", "keys": diagnostics["duplicates"][:20]})
    if diagnostics["nonstandard"]:
        gaps.append(
            {"code": "safetensors_nonstandard_constant", "tokens": diagnostics["nonstandard"]}
        )
    if not diagnostics["starts_with_brace"]:
        gaps.append({"code": "safetensors_header_nonstandard"})
    payload_len = None if declared_size is None else max(0, declared_size - consumed)
    metadata = header.get("__metadata__")
    if metadata is not None:
        if not isinstance(metadata, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in metadata.items()
        ):
            gaps.append({"code": "safetensors_metadata_invalid"})
    ranges: list[tuple[int, int, str]] = []
    for name, spec in sorted(header.items()):
        if name == "__metadata__":
            continue
        if not isinstance(spec, dict):
            gaps.append({"code": "safetensors_entry_invalid", "tensor": name})
            continue
        dtype = spec.get("dtype")
        shape = spec.get("shape")
        offsets = spec.get("data_offsets")
        if dtype not in SAFETENSORS_DTYPES:
            gaps.append({"code": "safetensors_unsupported_dtype", "tensor": name, "dtype": dtype})
            continue
        if (
            not isinstance(shape, list)
            or len(shape) > 8
            or any(not isinstance(d, int) or isinstance(d, bool) or d < 0 for d in shape)
        ):
            gaps.append({"code": "safetensors_invalid_shape", "tensor": name})
            continue
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or any(not isinstance(x, int) or isinstance(x, bool) or x < 0 for x in offsets)
            or offsets[0] > offsets[1]
        ):
            gaps.append({"code": "safetensors_invalid_offsets", "tensor": name})
            continue
        start, end = offsets
        expected = math.prod(shape) * SAFETENSORS_DTYPES[dtype]
        if end - start != expected:
            gaps.append(
                {
                    "code": "safetensors_span_mismatch",
                    "tensor": name,
                    "declared": end - start,
                    "expected": expected,
                }
            )
        if payload_len is not None and end > payload_len:
            gaps.append(
                {
                    "code": "safetensors_out_of_bounds",
                    "tensor": name,
                    "end": end,
                    "payload_len": payload_len,
                }
            )
        ranges.append((start, end, name))
    ranges.sort()
    for (_s1, e1, n1), (s2, _e2, n2) in itertools.pairwise(ranges):
        if s2 < e1:
            gaps.append({"code": "safetensors_overlap", "first": n1, "second": n2})
        elif s2 > e1:
            gaps.append({"code": "safetensors_gap", "after": n1, "before": n2})
    checks.append(
        {
            "id": "safetensors-tensors",
            "status": "pass" if not gaps else "fail",
            "count": len(ranges),
        }
    )
    return {
        "ok": not gaps,
        "checks": checks,
        "gaps": gaps,
        "header": header,
        "consumed": consumed,
        "payload_len": payload_len,
    }


def _range_response(transport: Any, url: str, start: int, end: int, *, max_bytes: int):
    """Fetch one bounded byte range through a real or test transport."""
    if hasattr(transport, "fetch"):
        return transport.fetch(url, byte_range=(start, end), max_bytes=max_bytes)
    headers = {"Range": f"bytes={start}-{end}"}
    spec = transport.request(url, headers, 30)
    if hasattr(spec, "read"):
        body = spec.read()
    elif hasattr(spec, "body"):
        body = bytes(spec.body)
    else:
        body = bytes(spec)
    status = int(getattr(spec, "status", 200) or 200)
    return type(
        "Resp",
        (),
        {"status": status, "body": body, "headers": dict(getattr(spec, "headers", {}) or {})},
    )()


def inspect_remote_headers(
    manifest: Manifest,
    transport: Any,
    *,
    budget: Budget | None = None,
    max_header_bytes: int = 16 * 1024 * 1024,
    max_shards: int = 64,
) -> dict[str, Any]:
    """Inspect safetensors headers via bounded byte ranges without transferring payloads."""
    structural: dict[str, Any] = {}
    gaps: list[dict[str, Any]] = []
    shards = [
        e
        for e in sorted(manifest.entries, key=lambda e: e.path)
        if e.path.lower().endswith(".safetensors")
    ][:max_shards]
    passed = 0
    for e in shards:
        if budget is not None:
            budget.check_deadline()
        try:
            url = (
                e.object_ref
                if e.object_ref and e.object_ref.startswith(("https://", "http://"))
                else (e.origin.rstrip("/") + "/" + e.path.lstrip("/"))
            )
            first = _range_response(transport, url, 0, 7, max_bytes=8)
            body = bytes(getattr(first, "body", b"") or b"")
            if len(body) < 8:
                gaps.append({"code": "safetensors_header_truncated", "path": e.path})
                continue
            n = int.from_bytes(body[:8], "little")
            if n <= 0 or n > max_header_bytes:
                gaps.append(
                    {"code": "safetensors_header_length_invalid", "path": e.path, "length": n}
                )
                continue
            if e.size is not None and 8 + n > e.size:
                gaps.append({"code": "safetensors_header_out_of_bounds", "path": e.path})
                continue
            if budget is not None:
                budget.charge("transferred_bytes", len(body), e.path)
            want = 8 + n
            if len(body) < want:
                rest = _range_response(transport, url, 8, want - 1, max_bytes=want - 8)
                more = bytes(getattr(rest, "body", b"") or b"")
                if budget is not None:
                    budget.charge("transferred_bytes", len(more), e.path)
                body = body[:8] + more
            if len(body) < want:
                gaps.append({"code": "safetensors_header_truncated", "path": e.path})
                continue
            res = inspect_safetensors_structure(body[:want], e.size)
            structural[e.path] = res
            if res.get("ok"):
                passed += 1
            else:
                for g in res.get("gaps") or []:
                    gaps.append({"path": e.path, **g})
        except Exception as ex:
            gaps.append({"code": "header_fetch_failed", "path": e.path, "reason": str(ex)[:200]})
    return {
        "header_only": True,
        "total": len(shards),
        "passed": passed,
        "ok": bool(shards) and passed == len(shards) and not gaps,
        "structural": structural,
        "gaps": gaps,
    }


def assess_model_load(
    manifest: Manifest,
    *,
    loader: str | None,
    staged_paths: Mapping[str, Path] | None = None,
    metadata_only: bool = False,
    custom_code_prohibited: bool = True,
) -> dict[str, Any]:
    """Assess a data-only load path without loading any model.

    Returns structural status, custom-code findings, unresolved external references and
    whether a strict data-only path is enforceable (otherwise hold).
    """
    entries = {e.path: e for e in manifest.entries}
    custom_code = sorted(
        p for p, e in entries.items() if e.role == "code" or p.lower().endswith((".py", ".pyc"))
    )
    loaders = {
        "safetensors": (".safetensors",),
        "gguf": (".gguf",),
        "onnx": (".onnx",),
        "keras": (".keras", ".h5"),
        "savedmodel": (".pb",),
    }
    normalized_loader = (loader or "").strip().lower()
    if not normalized_loader:
        return {
            "loader": None,
            "loader_named": False,
            "ok": False,
            "gaps": [{"code": "loader_not_named", "reason": "load requires an explicit loader"}],
            "custom_code": custom_code,
            "data_only_enforceable": False,
        }
    if normalized_loader not in loaders:
        return {
            "loader": normalized_loader,
            "loader_named": True,
            "ok": False,
            "gaps": [{"code": "loader_unsupported", "loader": normalized_loader}],
            "custom_code": custom_code,
            "data_only_enforceable": False,
        }
    exts = loaders[normalized_loader]
    weights = [p for p in entries if p.lower().endswith(exts)]
    gaps: list[dict[str, Any]] = []
    structural: dict[str, Any] = {}
    if not weights:
        gaps.append({"code": "model_assets_missing", "loader": normalized_loader})
    if metadata_only:
        gaps.append({"code": "metadata_only", "reason": "headers not structurally inspected"})
    if staged_paths:
        for path in weights:
            p = staged_paths.get(path)
            if p is None:
                gaps.append({"code": "model_asset_not_staged", "path": path})
                continue
            try:
                with open(p, "rb") as fh:
                    head = fh.read(GGUF_MAX_BYTES)
                size = p.stat().st_size
                if normalized_loader == "safetensors":
                    structural[path] = inspect_safetensors_structure(head, size)
                elif normalized_loader == "gguf":
                    structural[path] = inspect_gguf_structure(head, size)
                else:
                    gaps.append(
                        {
                            "code": "structure_not_inspected",
                            "path": path,
                            "loader": normalized_loader,
                        }
                    )
                if path in structural and structural[path].get("ok") is False:
                    gaps.extend(
                        {"code": g.get("code"), "path": path, "reason": g.get("reason")}
                        for g in structural[path].get("gaps", [])
                    )
            except OSError as ex:
                gaps.append({"code": "unreadable_asset", "path": path, "reason": str(ex)})
    # Shard map reconciliation when an index JSON is staged.
    if staged_paths:
        for path, p in staged_paths.items():
            if path.lower().endswith(".index.json"):
                try:
                    import json as _json

                    idx = _json.loads(p.read_text(encoding="utf-8"))
                    rec = reconcile_shard_map(manifest, idx, list(staged_paths))
                    structural[path] = {"shard_map": rec}
                    if not rec["ok"]:
                        gaps.append(
                            {
                                "code": "shard_map_unresolved",
                                "missing": rec["missing_shards"],
                                "unexpected": rec["unexpected_shards"],
                            }
                        )
                except Exception as ex:
                    gaps.append({"code": "shard_map_invalid", "reason": str(ex)})
    unresolved = [
        {"reference": u.reference, "reason": u.reason, "affected_actions": u.affected_actions}
        for u in manifest.unresolved
        if "load" in u.affected_actions
    ]
    if unresolved:
        gaps.extend({"code": "REFERENCE_UNRESOLVED", **u} for u in unresolved)
    # Data-only path: enforceable when the loader is a recognized data-only format and
    # repository custom code is prohibited (or absent). If custom code is present and not
    # prohibited, hold; execute remains a separate decision.
    data_only = normalized_loader in ("safetensors", "gguf", "onnx") and (
        not custom_code or custom_code_prohibited
    )
    if custom_code and not custom_code_prohibited:
        gaps.append(
            {
                "code": "custom_code_present",
                "files": custom_code,
                "reason": "custom code requires separate execute approval",
            }
        )
    if not data_only:
        gaps.append(
            {
                "code": "data_only_path_not_enforceable",
                "files": custom_code,
                "reason": "loader path cannot enforce a data-only boundary; hold",
            }
        )
    ok = bool(weights) and not gaps and data_only
    return {
        "loader": normalized_loader,
        "loader_named": True,
        "ok": ok,
        "weights": weights,
        "custom_code": custom_code,
        "custom_code_requires_execute_approval": bool(custom_code),
        "data_only_enforceable": data_only,
        "structural": structural,
        "gaps": gaps,
    }

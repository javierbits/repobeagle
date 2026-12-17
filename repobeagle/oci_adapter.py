"""OCI image resolution, layer inspection, whiteouts and offline layout export (T22).

Registry manifests/indexes are selected by platform and pinned to immutable digests.
Config and layers are verified against their digests and sizes. Layers are applied in
order to a virtual filesystem preserving origin and removed-file history, separating
final runtime reachability from sensitive data retained in historical layers. No
daemon or container is started.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import re
import struct
import tarfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .artifacts import open_tar_member
from .budgets import Budget
from .contracts import Manifest, ManifestEntry, UnresolvedReference
from .dependencies import DependencyError, Platform
from .store import Store

MEDIA_INDEX = "application/vnd.oci.image.index.v1+json"
MEDIA_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MEDIA_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
MEDIA_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
MEDIA_CONFIG = "application/vnd.oci.image.config.v1+json"
MEDIA_CONFIG_DOCKER = "application/vnd.docker.container.image.v1+json"
MEDIA_LAYER_TAR = "application/vnd.oci.image.layer.v1.tar"
MEDIA_LAYER_GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
MEDIA_LAYER_DOCKER_GZIP = "application/vnd.docker.image.rootfs.diff.tar.gzip"
MEDIA_LAYER_ZSTD = "application/vnd.oci.image.layer.v1.tar+zstd"
ALLOWED_LAYER_TYPES = {MEDIA_LAYER_TAR, MEDIA_LAYER_GZIP, MEDIA_LAYER_DOCKER_GZIP}
ALLOWED_MANIFEST_TYPES = {MEDIA_MANIFEST, MEDIA_DOCKER_MANIFEST, MEDIA_INDEX, MEDIA_LIST}
MAX_LAYER_BYTES = 512 * 1024 * 1024
SENSITIVE_NAME_RE = re.compile(
    r"(?i)(^|/)(\.env(\.[^/]*)?|id_rsa|id_ed25519|credentials(\.json)?|\.npmrc|\.netrc|\.docker/config\.json|\.git-credentials|\.bash_history|\.aws/credentials|secrets?\.(json|ya?ml|txt))$"
)
SENSITIVE_CONTENT_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}|password\s*[:=]|api[_-]?key\s*[:=]|secret\s*[:=]",
    re.I,
)
ARCH_MAP = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


@dataclass
class OCIRef:
    registry: str
    repository: str
    tag: str | None = None
    digest: str | None = None

    @property
    def reference(self) -> str:
        return self.digest or self.tag or "latest"

    def to_dict(self) -> dict[str, Any]:
        return {
            "registry": self.registry,
            "repository": self.repository,
            "tag": self.tag,
            "digest": self.digest,
        }


@dataclass
class OCIImage:
    ref: OCIRef
    index_digest: str | None
    manifest_digest: str
    manifest: dict[str, Any]
    config: dict[str, Any]
    config_digest: str
    platform: dict[str, Any]
    layers: list[dict[str, Any]] = field(default_factory=list)
    unresolved: list[UnresolvedReference] = field(default_factory=list)
    provenance: dict[str, Any] = field(default_factory=dict)
    signatures: dict[str, Any] = field(default_factory=dict)

    @property
    def identity(self) -> str:
        return f"{self.ref.registry}/{self.ref.repository}@{self.manifest_digest}"


def parse_oci_uri(uri: str) -> OCIRef:
    if not isinstance(uri, str) or not uri.startswith("oci://"):
        raise DependencyError("invalid_uri", f"not an oci URI: {uri!r}")
    rest = uri[len("oci://") :].strip()
    if not rest or rest.startswith("/") or ".." in rest.split("/"):
        raise DependencyError("invalid_uri", f"invalid oci URI {uri!r}")
    if "@" in rest:
        name, digest = rest.rsplit("@", 1)
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise DependencyError("invalid_uri", f"invalid digest {digest!r}")
        tag = None
    else:
        digest = None
        if ":" in rest.split("/")[-1]:
            name, tag = rest.rsplit(":", 1)
        else:
            name, tag = rest, "latest"
        if not tag or "/" in tag:
            raise DependencyError("invalid_uri", f"invalid tag in {uri!r}")
    parts = name.split("/")
    if len(parts) < 2:
        raise DependencyError("invalid_uri", "oci URI needs registry/repository")
    registry = parts[0]
    if not re.fullmatch(r"[A-Za-z0-9.-]+(?::\d+)?", registry):
        raise DependencyError("invalid_uri", f"invalid registry {registry!r}")
    repository = "/".join(parts[1:])
    if not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*", repository):
        raise DependencyError("invalid_uri", f"invalid repository {repository!r}")
    return OCIRef(registry=registry, repository=repository, tag=tag, digest=digest)


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class OCIRegistry:
    def __init__(
        self,
        transport: Any,
        *,
        scheme: str = "https",
        credential_for: Callable[[str, str], Any] | None = None,
        budget: Budget | None = None,
    ):
        self.transport = transport
        self.scheme = scheme
        self.credential_for = credential_for
        self.budget = budget
        self._tokens: dict[tuple[str, str], str] = {}
        self.token_requests: list[dict[str, Any]] = []

    def base(self, ref: OCIRef) -> str:
        return f"{self.scheme}://{ref.registry}/v2/{ref.repository}"

    def _http(
        self,
        url: str,
        *,
        headers: Mapping[str, Any] | None = None,
        timeout: float = 60,
        max_bytes: int = 64 * 1024 * 1024,
    ) -> Any:
        """Perform one bounded HTTP exchange through the shared transport contract."""
        fetch = getattr(self.transport, "fetch", None)
        if not callable(fetch):
            raise DependencyError(
                "transport_unsupported",
                "OCI registry transport must implement the shared fetch() contract",
            )
        return fetch(
            url,
            headers=headers,
            timeout=timeout,
            max_bytes=max_bytes,
            allow_authorization=True,
            allow_statuses=(401,),
        )

    def _auth_challenge(self, header: str | None) -> dict[str, str] | None:
        if not header or not header.lower().startswith("bearer "):
            return None
        out = {}
        for m in re.finditer(r'(\w+)="([^"]*)"', header):
            out[m.group(1)] = m.group(2)
        return out

    def _token(
        self, ref: OCIRef, challenge: dict[str, str], response_headers: Mapping[str, Any]
    ) -> str:
        key = (ref.registry, ref.repository)
        if key in self._tokens:
            return self._tokens[key]
        realm = challenge.get("realm")
        if not realm:
            raise DependencyError("registry_auth", "bearer challenge missing realm")
        service = challenge.get("service", "")
        scope = f"repository:{ref.repository}:pull"
        url = f"{realm}?service={service}&scope={scope}" if realm else ""
        self.token_requests.append({"url": url, "scope": scope, "repository": ref.repository})
        headers = {"Accept": "application/json"}
        cred = self.credential_for(ref.registry, scope) if self.credential_for else None
        if cred:
            token = cred[1] if isinstance(cred, tuple) else str(cred)
            headers["Authorization"] = "Basic " + base64.b64encode(f"{token}".encode()).decode()
        resp = self._http(url, headers=headers, timeout=30, max_bytes=4 * 1024 * 1024)
        status = getattr(resp, "status", 200)
        body = getattr(resp, "body", b"") or b""
        if status >= 400:
            raise DependencyError("registry_auth", f"token request failed with status {status}")
        try:
            doc = json.loads(body.decode("utf-8"))
        except Exception:
            raise DependencyError("registry_auth", "token response is not JSON")
        tok = doc.get("token") or doc.get("access_token")
        if not tok:
            raise DependencyError("registry_auth", "token response missing token")
        self._tokens[key] = tok
        return tok

    def get(
        self, ref: OCIRef, path: str, accept: str, max_bytes: int = 64 * 1024 * 1024
    ) -> tuple[bytes, dict[str, Any], dict[str, Any]]:
        url = self.base(ref) + path
        headers = {"Accept": accept}
        key = (ref.registry, ref.repository)
        if key in self._tokens:
            headers["Authorization"] = f"Bearer {self._tokens[key]}"
        resp = self._http(url, headers=headers, timeout=60, max_bytes=max_bytes)
        status = getattr(resp, "status", 200)
        if status == 401:
            response_headers = {
                k.lower(): v for k, v in (getattr(resp, "headers", {}) or {}).items()
            }
            challenge = self._auth_challenge(response_headers.get("www-authenticate"))
            if challenge is None:
                raise DependencyError(
                    "registry_auth", "registry requires unsupported authentication"
                )
            tok = self._token(ref, challenge, getattr(resp, "headers", {}) or {})
            headers["Authorization"] = f"Bearer {tok}"
            resp = self._http(url, headers=headers, timeout=60, max_bytes=max_bytes)
            status = getattr(resp, "status", 200)
        if status >= 400:
            raise DependencyError(
                "registry_error", f"registry GET {path} failed with status {status}"
            )
        body = bytes(getattr(resp, "body", b"") or b"")
        if len(body) > max_bytes:
            raise DependencyError("response_too_large", f"response {len(body)} exceeds {max_bytes}")
        if self.budget is not None:
            self.budget.charge("transferred_bytes", len(body), path)
        return body, dict(getattr(resp, "headers", {}) or {}), {"url": url, "status": status}

    def fetch_manifest(self, ref: OCIRef, reference: str) -> tuple[dict[str, Any], bytes, str]:
        accept = ", ".join([MEDIA_INDEX, MEDIA_LIST, MEDIA_MANIFEST, MEDIA_DOCKER_MANIFEST])
        body, headers, _meta = self.get(ref, f"/manifests/{reference}", accept)
        media_type = headers.get("Content-Type") or headers.get("content-type") or ""
        try:
            doc = json.loads(body.decode("utf-8"))
        except Exception as ex:
            raise DependencyError("manifest_invalid", f"manifest is not JSON: {ex}")
        if not isinstance(doc, dict):
            raise DependencyError("manifest_invalid", "manifest is not an object")
        mt = doc.get("mediaType") or media_type.split(";")[0].strip()
        doc["_mediaType"] = mt
        digest = _sha256(body)
        if reference.startswith("sha256:") and digest != reference:
            raise DependencyError(
                "digest_mismatch", f"manifest digest {digest} does not match requested {reference}"
            )
        return doc, body, digest


def _platform_matches(platform: Mapping[str, Any], want: Mapping[str, Any]) -> bool:
    if not platform:
        return False
    os_name = platform.get("os")
    arch = platform.get("architecture")
    if want.get("os") and os_name != want.get("os"):
        return False
    want_arch = ARCH_MAP.get(str(want.get("arch") or ""), want.get("arch"))
    have_arch = ARCH_MAP.get(str(arch or ""), arch)
    if want_arch and have_arch != want_arch:
        return False
    if want.get("variant") and platform.get("variant") != want.get("variant"):
        return False
    return True


def _fetch_manifest_bytes(
    registry: OCIRegistry, ref: OCIRef, digest: str, max_bytes: int = 32 * 1024 * 1024
) -> tuple[dict[str, Any], bytes]:
    accept = ", ".join([MEDIA_MANIFEST, MEDIA_DOCKER_MANIFEST])
    body, headers, _ = registry.get(ref, f"/manifests/{digest}", accept, max_bytes=max_bytes)
    if _sha256(body) != digest:
        raise DependencyError("digest_mismatch", f"manifest {digest} bytes do not match digest")
    try:
        doc = json.loads(body.decode("utf-8"))
    except Exception as ex:
        raise DependencyError("manifest_invalid", f"manifest is not JSON: {ex}")
    if not isinstance(doc, dict):
        raise DependencyError("manifest_invalid", "manifest is not an object")
    doc["_mediaType"] = (
        doc.get("mediaType") or (headers.get("Content-Type") or "").split(";")[0].strip()
    )
    return doc, body


def _fetch_blob(
    registry: OCIRegistry,
    ref: OCIRef,
    digest: str,
    size: int | None,
    max_bytes: int = MAX_LAYER_BYTES,
) -> bytes:
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""):
        raise DependencyError("unsupported_digest", f"unsupported blob digest {digest!r}")
    body, _, _ = registry.get(ref, f"/blobs/{digest}", "*/*", max_bytes=max_bytes)
    observed = _sha256(body)
    if observed != digest:
        raise DependencyError(
            "digest_mismatch", f"blob {digest} bytes changed (observed {observed})"
        )
    if size is not None and len(body) != size:
        raise DependencyError(
            "size_mismatch", f"blob {digest} size {len(body)} != descriptor size {size}"
        )
    return body


def _descriptor_media(desc: Mapping[str, Any]) -> str:
    return str(desc.get("mediaType") or "")


def inspect_image(
    uri_or_ref: str | OCIRef,
    registry: OCIRegistry,
    *,
    platform: Platform | Mapping[str, Any] | str | None = None,
    signatures: Mapping[str, Any] | None = None,
    budget: Budget | None = None,
) -> OCIImage:
    ref = parse_oci_uri(uri_or_ref) if isinstance(uri_or_ref, str) else uri_or_ref
    plat = platform if isinstance(platform, Platform) else Platform.parse(platform)
    want = {
        "os": {"darwin": "darwin", "win32": "windows"}.get(plat.os, plat.os),
        "arch": ARCH_MAP.get(plat.arch, plat.arch),
    }
    top_ref = ref.digest or ref.tag or "latest"
    top, _top_bytes, top_digest = registry.fetch_manifest(ref, top_ref)
    unresolved: list[UnresolvedReference] = []
    index_digest = None
    selected_digest = top_digest
    manifest = top
    if top.get("_mediaType") in (MEDIA_INDEX, MEDIA_LIST) or "manifests" in top:
        index_digest = top_digest
        candidates = top["manifests"] if isinstance(top.get("manifests"), list) else []
        chosen = None
        for desc in candidates:
            if isinstance(desc, Mapping) and _platform_matches(desc.get("platform") or {}, want):
                chosen = desc
                break
        if chosen is None:
            raise DependencyError("platform_unavailable", f"no manifest for platform {want}")
        selected_digest = str(chosen.get("digest") or "")
        manifest, _mbytes = _fetch_manifest_bytes(registry, ref, selected_digest)
    mt = manifest.get("_mediaType")
    if mt not in ALLOWED_MANIFEST_TYPES:
        raise DependencyError("unknown_media", f"unknown manifest media type {mt!r}")
    config_desc = manifest.get("config")
    if not isinstance(config_desc, Mapping) or not config_desc.get("digest"):
        raise DependencyError("manifest_invalid", "manifest missing config descriptor")
    config_media = _descriptor_media(config_desc)
    if config_media not in (MEDIA_CONFIG, MEDIA_CONFIG_DOCKER):
        unresolved.append(
            UnresolvedReference(
                reference=f"config:{config_desc.get('digest')}",
                reason=f"unknown config media type {config_media}",
                affected_actions=["download", "install", "execute"],
            )
        )
    config_digest = str(config_desc.get("digest"))
    config_bytes = _fetch_blob(
        registry, ref, config_digest, config_desc.get("size"), max_bytes=16 * 1024 * 1024
    )
    try:
        config = json.loads(config_bytes.decode("utf-8"))
    except Exception as ex:
        raise DependencyError("config_invalid", f"image config is not JSON: {ex}")
    if not isinstance(config, dict):
        raise DependencyError("config_invalid", "image config is not an object")
    layers: list[dict[str, Any]] = []
    layer_descs = manifest["layers"] if isinstance(manifest.get("layers"), list) else []
    for desc in layer_descs:
        if not isinstance(desc, Mapping):
            continue
        media = _descriptor_media(desc)
        digest = str(desc.get("digest") or "")
        size = desc.get("size")
        entry: dict[str, Any] = {
            "digest": digest,
            "size": size,
            "mediaType": media,
            "annotations": dict(desc.get("annotations") or {}),
            "foreign": bool(desc.get("urls")),
        }
        if media not in ALLOWED_LAYER_TYPES:
            if media == MEDIA_LAYER_ZSTD:
                entry["error"] = "zstd layer unsupported in stdlib-only inspection"
            else:
                entry["error"] = f"unknown layer media type {media}"
            unresolved.append(
                UnresolvedReference(
                    reference=digest or f"layer-{len(layers)}",
                    reason=entry["error"],
                    affected_actions=["download", "install", "execute"],
                )
            )
        layers.append(entry)
    if config.get("os") and config.get("architecture"):
        if config.get("os") != want.get("os") or ARCH_MAP.get(
            config["architecture"], config["architecture"]
        ) != want.get("arch"):
            unresolved.append(
                UnresolvedReference(
                    reference=f"{config.get('os')}/{config.get('architecture')}",
                    reason=f"config platform differs from requested {want.get('os')}/{want.get('arch')}",
                    affected_actions=["execute"],
                )
            )
    cfg_section = config["config"] if isinstance(config.get("config"), dict) else {}
    runtime: dict[str, Any] = {
        "entrypoint": cfg_section.get("Entrypoint"),
        "cmd": cfg_section.get("Cmd"),
        "user": cfg_section.get("User"),
        "env": cfg_section.get("Env") or [],
        "working_dir": cfg_section.get("WorkingDir"),
        "labels": cfg_section.get("Labels") or {},
        "exposed_ports": cfg_section.get("ExposedPorts") or {},
        "volumes": cfg_section.get("Volumes") or {},
    }
    labels = runtime["labels"]
    provenance = {
        "base": labels.get("org.opencontainers.image.base.name")
        or labels.get("org.opencontainers.image.base.digest")
        or None,
        "created": config.get("created"),
        "architecture": config.get("architecture"),
        "os": config.get("os"),
        "history": config.get("history") or [],
        "labels": labels,
    }
    if not provenance["base"]:
        unresolved.append(
            UnresolvedReference(
                reference="base-image",
                reason="base image provenance not declared in config labels",
                affected_actions=[],
            )
        )
    image = OCIImage(
        ref=ref,
        index_digest=index_digest,
        manifest_digest=selected_digest,
        manifest=manifest,
        config=config,
        config_digest=config_digest,
        platform={"os": config.get("os"), "architecture": config.get("architecture")},
        layers=layers,
        unresolved=unresolved,
        provenance={**provenance, "runtime": runtime},
        signatures=dict(signatures or {}),
    )
    return image


def _elf_needed(data: bytes) -> list[str]:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return []
    try:
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
        sections = []
        for i in range(min(e_shnum, 64)):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(data):
                break
            _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link = (
                struct.unpack_from("<IIQQQQI", data, off)
            )
            sections.append(
                {"type": sh_type, "offset": sh_offset, "size": sh_size, "link": sh_link}
            )
        needed = []
        for sec in sections:
            if sec["type"] != 6:  # SHT_DYNAMIC
                continue
            if sec["link"] >= len(sections):
                continue
            strtab = sections[sec["link"]]
            str_off, str_size = strtab["offset"], strtab["size"]
            if str_off + str_size > len(data):
                continue
            dyn = data[sec["offset"] : sec["offset"] + sec["size"]]
            for j in range(0, len(dyn) - 15, 16):
                tag, val = struct.unpack_from("<qQ", dyn, j)
                if tag == 0:
                    break
                if tag == 1 and val < str_size:  # DT_NEEDED
                    start = str_off + val
                    end = data.find(b"\x00", start, str_off + str_size)
                    if end > start:
                        needed.append(data[start:end].decode("utf-8", "replace"))
        return sorted(set(needed))
    except Exception:
        return []


def _parse_dpkg_status(text: str) -> list[dict[str, str]]:
    packages = []
    for block in text.split("\n\n"):
        name = version = arch = status = None
        for line in block.splitlines():
            if line.startswith("Package: "):
                name = line.split(": ", 1)[1].strip()
            elif line.startswith("Version: "):
                version = line.split(": ", 1)[1].strip()
            elif line.startswith("Architecture: "):
                arch = line.split(": ", 1)[1].strip()
            elif line.startswith("Status: "):
                status = line.split(": ", 1)[1].strip()
        if name and version:
            packages.append(
                {
                    "manager": "dpkg",
                    "name": name,
                    "version": version,
                    "arch": arch or "",
                    "status": status or "",
                }
            )
    return packages


def _parse_apk_installed(text: str) -> list[dict[str, str]]:
    packages = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        _name, _, _version = line.partition("-")
        # apk installed db format name-version-rN
        m = re.match(r"^(.+?)-([^-]+-r\d+)$", line)
        if m:
            packages.append(
                {
                    "manager": "apk",
                    "name": m.group(1),
                    "version": m.group(2),
                    "arch": "",
                    "status": "installed",
                }
            )
    return packages


def _norm_path(name: str) -> str | None:
    while name.startswith("/"):
        name = name[1:]
    parts = []
    for part in name.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return "/".join(parts) if parts else None


def _summarize_layer(layer_digest: str, data: bytes, media: str) -> dict[str, Any]:
    """Parse one layer into a JSON-serializable summary reusable across images by digest."""
    if media == MEDIA_LAYER_GZIP or media == MEDIA_LAYER_DOCKER_GZIP:
        try:
            raw = gzip.decompress(data)
        except Exception as ex:
            raise DependencyError("layer_invalid", f"layer {layer_digest} gzip failed: {ex}")
    else:
        raw = data
    entries: list[dict[str, Any]] = []
    ops: list[dict[str, Any]] = []
    whiteouts: list[str] = []
    opaque_dirs: list[str] = []
    sensitive: list[dict[str, str]] = []
    packages_by_path: dict[str, list[dict[str, str]]] = {}
    native_by_path: dict[str, list[str]] = {}
    try:
        tf = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    except tarfile.TarError as ex:
        raise DependencyError("layer_invalid", f"layer {layer_digest} is not a tar archive: {ex}")
    with tf:
        for m in tf.getmembers():
            path = _norm_path(m.name)
            if path is None:
                raise DependencyError(
                    "unsafe_path", f"layer {layer_digest} contains unsafe path {m.name!r}"
                )
            base = path.rsplit("/", 1)[-1]
            parent = path.rsplit("/", 1)[0] if "/" in path else ""
            if base == ".wh..wh..opq":
                opaque_dirs.append(parent)
                ops.append({"op": "opaque", "parent": parent})
                continue
            if base.startswith(".wh."):
                target_name = base[4:]
                target = f"{parent}/{target_name}" if parent else target_name
                whiteouts.append(target)
                ops.append({"op": "whiteout", "target": target})
                continue
            if m.isdir():
                entry = {"path": path, "type": "dir", "mode": m.mode, "size": 0}
                entries.append(entry)
                ops.append({"op": "entry", "entry": entry})
                continue
            if m.issym() or m.islnk():
                entry = {
                    "path": path,
                    "type": "symlink" if m.issym() else "hardlink",
                    "target": m.linkname,
                    "mode": m.mode,
                    "size": 0,
                }
                entries.append(entry)
                ops.append({"op": "entry", "entry": entry})
                continue
            if not m.isfile():
                continue
            payload = open_tar_member(tf, m).read() if m.size <= 64 * 1024 * 1024 else b""
            entry = {
                "path": path,
                "type": "file",
                "mode": m.mode,
                "size": m.size,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
            entries.append(entry)
            ops.append({"op": "entry", "entry": entry})
            name_match = bool(SENSITIVE_NAME_RE.search(path))
            content_match = (
                bool(SENSITIVE_CONTENT_RE.search(payload.decode("utf-8", "replace")))
                if payload
                else False
            )
            if name_match or content_match:
                sensitive.append(
                    {
                        "path": path,
                        "reason": "sensitive-name" if name_match else "sensitive-content",
                    }
                )
            if path in ("var/lib/dpkg/status", "usr/lib/opkg/status"):
                packages_by_path[path] = _parse_dpkg_status(payload.decode("utf-8", "replace"))
            elif path == "lib/apk/db/installed":
                packages_by_path[path] = _parse_apk_installed(payload.decode("utf-8", "replace"))
            if payload[:4] == b"\x7fELF":
                needed = _elf_needed(payload)
                if needed:
                    native_by_path[path] = needed
    return {
        "entries": entries,
        "ops": ops,
        "whiteouts": whiteouts,
        "opaque_dirs": opaque_dirs,
        "sensitive": sensitive,
        "packages_by_path": packages_by_path,
        "native_deps_by_path": native_by_path,
    }


def inspect_layers(
    image: OCIImage,
    registry: OCIRegistry,
    *,
    budget: Budget | None = None,
    fact_cache: Any = None,
    workspace: str = "oci",
) -> dict[str, Any]:
    fs: dict[str, dict[str, Any]] = {}
    history: list[dict[str, Any]] = []
    layer_stats = []
    summaries: list[tuple[int, str, dict[str, Any]]] = []
    cache_info: dict[str, Any] = {"hits": 0, "misses": 0, "reasons": []}
    for idx, layer in enumerate(image.layers):
        if layer.get("error") or not layer.get("digest"):
            layer_stats.append(
                {"layer": idx, "digest": layer.get("digest"), "skipped": layer.get("error")}
            )
            continue
        if layer.get("foreign"):
            layer_stats.append(
                {
                    "layer": idx,
                    "digest": layer.get("digest"),
                    "skipped": "foreign/nondistributable layer",
                }
            )
            continue
        digest = layer["digest"]
        data = _fetch_blob(registry, image.ref, digest, layer.get("size"))
        media = layer.get("mediaType") or MEDIA_LAYER_TAR
        if fact_cache is not None:
            res = fact_cache.analyze_path(
                workspace,
                f"layer:{digest}",
                data,
                role="oci-layer",
                parser="oci-layer",
                parser_version="1",
                analyze=lambda b, d=digest, m=media: _summarize_layer(d, b, m),
            )
            summary = res["fact"]
            if res.get("hit"):
                cache_info["hits"] += 1
            else:
                cache_info["misses"] += 1
            cache_info["reasons"].append(res.get("reason"))
        else:
            summary = _summarize_layer(digest, data, media)
        summaries.append((idx, digest, summary))
    for idx, digest, summary in summaries:
        stats: dict[str, Any] = {
            "layer": idx,
            "digest": digest,
            "added": 0,
            "modified": 0,
            "removed": 0,
            "whiteouts": 0,
            "opaque_dirs": 0,
        }
        ops = summary.get("ops")
        if ops is None:
            ops = (
                [{"op": "opaque", "parent": p} for p in summary.get("opaque_dirs") or []]
                + [{"op": "whiteout", "target": t} for t in summary.get("whiteouts") or []]
                + [{"op": "entry", "entry": e} for e in summary.get("entries") or []]
            )
        for op in ops:
            if op["op"] == "opaque":
                parent = op.get("parent") or ""
                prefix = (parent + "/") if parent else ""
                for existing in list(fs.keys()):
                    if existing.startswith(prefix):
                        origin = fs.pop(existing)
                        history.append(
                            {
                                "action": "opaque-remove",
                                "path": existing,
                                "layer": digest,
                                "layer_index": idx,
                                "previous_origin": origin,
                            }
                        )
                        stats["removed"] += 1
                stats["opaque_dirs"] += 1
                continue
            if op["op"] == "whiteout":
                target = op["target"]
                removed = fs.pop(target, None)
                prefix = target + "/"
                for p in [p for p in list(fs.keys()) if p.startswith(prefix)]:
                    removed = removed or fs.pop(p)
                if removed is not None:
                    history.append(
                        {
                            "action": "whiteout",
                            "path": target,
                            "layer": digest,
                            "layer_index": idx,
                            "previous_origin": removed,
                        }
                    )
                    stats["removed"] += 1
                else:
                    history.append(
                        {
                            "action": "whiteout-missing",
                            "path": target,
                            "layer": digest,
                            "layer_index": idx,
                        }
                    )
                stats["whiteouts"] += 1
                continue
            entry = op.get("entry") or {}
            path = entry.get("path")
            if not path:
                continue
            kind = entry.get("type")
            if kind == "dir":
                fs[path] = {
                    "type": "dir",
                    "origin": digest,
                    "layer_index": idx,
                    "mode": entry.get("mode"),
                    "size": 0,
                }
                continue
            if kind in ("symlink", "hardlink"):
                fs[path] = {
                    "type": kind,
                    "target": entry.get("target"),
                    "origin": digest,
                    "layer_index": idx,
                    "mode": entry.get("mode"),
                    "size": 0,
                }
                history.append({"action": "add", "path": path, "layer": digest, "layer_index": idx})
                stats["added"] += 1
                continue
            if kind != "file":
                continue
            prev = fs.get(path)
            if prev is not None:
                history.append(
                    {
                        "action": "overwrite",
                        "path": path,
                        "layer": digest,
                        "layer_index": idx,
                        "previous_origin": prev,
                        "previous_size": prev.get("size"),
                    }
                )
                stats["modified"] += 1
            else:
                history.append({"action": "add", "path": path, "layer": digest, "layer_index": idx})
                stats["added"] += 1
            fs[path] = {
                "type": "file",
                "origin": digest,
                "layer_index": idx,
                "mode": entry.get("mode"),
                "size": entry.get("size"),
                "sha256": entry.get("sha256"),
            }
        layer_stats.append(stats)
    packages: list[dict[str, str]] = []
    native_deps: dict[str, list[str]] = {}
    summary_by_digest = {digest: summary for _, digest, summary in summaries}
    for path, entry in fs.items():
        if entry.get("type") != "file":
            continue
        layer_origin = entry["origin"]
        summary = summary_by_digest.get(layer_origin) or {}
        packages.extend((summary.get("packages_by_path") or {}).get(path) or [])
        needed = (summary.get("native_deps_by_path") or {}).get(path)
        if needed:
            native_deps[path] = needed
    sensitive_historical: list[dict[str, Any]] = []
    for idx, digest, summary in summaries:
        for s in summary.get("sensitive") or []:
            path = s["path"]
            final = fs.get(path)
            sensitive_historical.append(
                {
                    "path": path,
                    "layer": digest,
                    "layer_index": idx,
                    "reason": s.get("reason"),
                    "present_in_final": final is not None and final.get("origin") == digest,
                    "removed_in_final": final is None,
                }
            )
    historical_paths: dict[str, list[dict[str, Any]]] = {}
    for event in history:
        path = event.get("path")
        if path:
            historical_paths.setdefault(path, []).append(
                {
                    "action": event["action"],
                    "layer": event.get("layer"),
                    "layer_index": event.get("layer_index"),
                }
            )
    runtime = (image.provenance.get("runtime") or {}) if isinstance(image.provenance, dict) else {}
    final_public = {path: dict(entry) for path, entry in sorted(fs.items())}
    return {
        "layer_stats": layer_stats,
        "final_files": final_public,
        "runtime_reachable": sorted(final_public.keys()),
        "historical_paths": historical_paths,
        "history": history,
        "removed_files": sorted(
            {e["path"] for e in history if e["action"] in ("whiteout", "opaque-remove")}
        ),
        "overwritten_files": sorted({e["path"] for e in history if e["action"] == "overwrite"}),
        "sensitive_historical": sensitive_historical,
        "sensitive_in_final": [p for p in final_public if SENSITIVE_NAME_RE.search(p)],
        "packages": sorted(packages, key=lambda p: (p.get("name") or "", p.get("version") or "")),
        "native_dependencies": native_deps,
        "runtime": runtime,
        "layers_applied": len(summaries),
        "cache": cache_info,
    }


def _blob_map(
    image: OCIImage, registry: OCIRegistry, *, include_layers: bool = True
) -> dict[str, bytes]:
    blobs: dict[str, bytes] = {}
    manifest_bytes = json.dumps(
        {k: v for k, v in image.manifest.items() if not k.startswith("_")},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    # Preserve original manifest bytes when their digest matches the canonical form.
    if _sha256(manifest_bytes) != image.manifest_digest:
        body, _, _ = registry.get(image.ref, f"/manifests/{image.manifest_digest}", MEDIA_MANIFEST)
        if _sha256(body) == image.manifest_digest:
            manifest_bytes = body
    blobs[image.manifest_digest] = manifest_bytes
    config_bytes = _fetch_blob(
        registry, image.ref, image.config_digest, None, max_bytes=16 * 1024 * 1024
    )
    blobs[image.config_digest] = config_bytes
    if include_layers:
        for layer in image.layers:
            if layer.get("error") or layer.get("foreign"):
                continue
            blobs[layer["digest"]] = _fetch_blob(
                registry, image.ref, layer["digest"], layer.get("size")
            )
    return blobs


def fetch_attestations_and_signatures(
    image: OCIImage,
    registry: OCIRegistry,
    *,
    verifier: Callable[[dict[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Query OCI referrers for cosign signatures and in-toto attestations."""
    signatures: list[dict[str, Any]] = []
    attestations: list[dict[str, Any]] = []
    try:
        body, _, _ = registry.get(
            image.ref,
            f"/referrers/{image.manifest_digest}",
            MEDIA_INDEX,
            max_bytes=8 * 1024 * 1024,
        )
        doc = json.loads(body.decode("utf-8"))
    except Exception as ex:
        return {
            "available": False,
            "reason": str(ex),
            "signatures": [],
            "attestations": [],
            "verified": False,
        }
    for desc in doc.get("manifests") or []:
        if not isinstance(desc, Mapping):
            continue
        artifact_type = str(desc.get("artifactType") or "")
        digest = str(desc.get("digest") or "")
        if not digest.startswith("sha256:"):
            continue
        kind = (
            "signature"
            if "cosign" in artifact_type or "signature" in artifact_type
            else "attestation"
            if "attestation" in artifact_type or "in-toto" in artifact_type
            else None
        )
        if kind is None:
            continue
        try:
            mbytes, _, _ = registry.get(
                image.ref, f"/manifests/{digest}", MEDIA_MANIFEST, max_bytes=4 * 1024 * 1024
            )
            if _sha256(mbytes) != digest:
                raise DependencyError(
                    "digest_mismatch", f"referrer manifest {digest} digest mismatch"
                )
            mdoc = json.loads(mbytes.decode("utf-8"))
        except Exception as ex:
            entry = {
                "digest": digest,
                "artifactType": artifact_type,
                "present": False,
                "error": str(ex),
            }
            (signatures if kind == "signature" else attestations).append(entry)
            continue
        verified = bool(verifier(mdoc)) if verifier is not None else False
        entry = {
            "digest": digest,
            "artifactType": artifact_type,
            "present": True,
            "verified": verified,
            "verification": "trusted"
            if verified
            else ("unverified" if verifier is None else "failed"),
            "subject_digest": image.manifest_digest,
        }
        (signatures if kind == "signature" else attestations).append(entry)
    return {
        "available": True,
        "signatures": signatures,
        "attestations": attestations,
        "verified": bool(signatures) and all(s.get("verified") for s in signatures),
        "attestation_verified": bool(attestations) and all(a.get("verified") for a in attestations),
    }


def oci_manifest(image: OCIImage) -> Manifest:
    entries: list[ManifestEntry] = []
    unresolved = list(image.unresolved)
    manifest_desc = next(
        (
            d
            for d in (image.manifest.get("manifests") or [])
            if isinstance(d, Mapping) and d.get("digest") == image.manifest_digest
        ),
        None,
    )
    entries.append(
        ManifestEntry(
            path=f"manifest-{image.manifest_digest.split(':', 1)[1]}.json",
            type="file",
            role="manifest",
            size=manifest_desc.get("size") if manifest_desc else None,
            mode=0o644,
            digest=image.manifest_digest,
            digest_algorithm="sha256",
            source="oci-registry",
            verification_scope="full",
            origin=image.ref.registry,
            object_ref=f"https://{image.ref.registry}/v2/{image.ref.repository}/manifests/{image.manifest_digest}",
        )
    )
    config_desc = (
        image.manifest["config"] if isinstance(image.manifest.get("config"), Mapping) else {}
    )
    entries.append(
        ManifestEntry(
            path=f"config-{image.config_digest.split(':', 1)[1]}.json",
            type="file",
            role="config",
            size=config_desc.get("size"),
            mode=0o644,
            digest=image.config_digest,
            digest_algorithm="sha256",
            source="oci-registry",
            verification_scope="full",
            origin=image.ref.registry,
            object_ref=f"https://{image.ref.registry}/v2/{image.ref.repository}/blobs/{image.config_digest}",
        )
    )
    for idx, layer in enumerate(image.layers):
        if not layer.get("digest"):
            continue
        entries.append(
            ManifestEntry(
                path=f"layer-{idx}-{layer['digest'].split(':', 1)[1]}.tar",
                type="file",
                role="layer",
                size=layer.get("size"),
                mode=0o644,
                digest=layer["digest"],
                digest_algorithm="sha256",
                source="oci-registry",
                verification_scope="full" if not layer.get("error") else "none",
                origin=image.ref.registry,
                object_ref=f"https://{image.ref.registry}/v2/{image.ref.repository}/blobs/{layer['digest']}",
            )
        )
    runtime = image.provenance.get("runtime") if isinstance(image.provenance, dict) else {}
    selection = {
        "platform": image.platform,
        "index_digest": image.index_digest,
        "media_types": [layer.get("mediaType") for layer in image.layers],
        "runtime": runtime or {},
        "base": image.provenance.get("base") if isinstance(image.provenance, dict) else None,
        "signatures": image.signatures,
        "start_container": False,
    }
    return Manifest(
        origin=f"{image.ref.registry}/{image.ref.repository}",
        target_id=image.ref.repository,
        requested_ref=image.ref.reference,
        requested_identity=f"{image.ref.registry}/{image.ref.repository}:{image.ref.reference}",
        resolved_revision=image.manifest_digest,
        resolver="oci",
        resolver_version="1",
        platform=dict(image.platform),
        selection=selection,
        entries=entries,
        dependencies=[],
        unresolved=unresolved,
    )


def prepare_offline_oci(
    image: OCIImage,
    store: Store,
    registry: OCIRegistry,
    *,
    budget: Budget | None = None,
) -> dict[str, Any]:
    blobs: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for entry in oci_manifest(image).entries:
        if entry.role == "layer" and entry.verification_scope == "none":
            continue
        if not entry.digest:
            continue
        try:
            if entry.role == "manifest":
                data, _, _ = registry.get(image.ref, f"/manifests/{entry.digest}", MEDIA_MANIFEST)
                if _sha256(data) != entry.digest:
                    raise DependencyError(
                        "digest_mismatch", f"manifest {entry.digest} bytes changed"
                    )
            else:
                data = _fetch_blob(registry, image.ref, entry.digest, entry.size)
            rec = store.put_bytes(data, expected_digest=entry.digest, algorithm="sha256")
            blobs[entry.digest] = {
                "digest": rec.digest,
                "size": len(data),
                "path": str(store.blob_path(rec.digest)),
                "role": entry.role,
            }
        except Exception as ex:
            missing.append(f"{entry.digest}: {ex}")
    ok = not missing and len(blobs) == sum(
        1
        for e in oci_manifest(image).entries
        if not (e.role == "layer" and e.verification_scope == "none")
    )
    return {
        "ok": ok,
        "ecosystem": "oci",
        "manifest_digest": image.manifest_digest,
        "config_digest": image.config_digest,
        "index_digest": image.index_digest,
        "blobs": blobs,
        "missing": missing,
        "platform": image.platform,
        "scripts_disabled": True,
        "container_started": False,
    }


def export_oci_layout(
    offline_set: Mapping[str, Any], image: OCIImage, dest: str | Path
) -> dict[str, Any]:
    dest = Path(dest)
    blobs_dir = dest / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    exported = []
    for digest, info in (offline_set.get("blobs") or {}).items():
        if not digest.startswith("sha256:"):
            continue
        src = Path(info["path"])
        data = src.read_bytes()
        if _sha256(data) != digest:
            raise DependencyError("digest_mismatch", f"blob {digest} bytes changed before export")
        out = blobs_dir / digest.split(":", 1)[1]
        out.write_bytes(data)
        exported.append(digest)
    (dest / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}), encoding="utf-8")
    descriptor = {
        "mediaType": MEDIA_MANIFEST,
        "digest": image.manifest_digest,
        "size": (blobs_dir / image.manifest_digest.split(":", 1)[1]).stat().st_size,
        "platform": image.platform,
        "annotations": {"org.opencontainers.image.ref.name": image.ref.reference},
    }
    index = {
        "schemaVersion": 2,
        "mediaType": MEDIA_INDEX,
        "manifests": [descriptor],
    }
    (dest / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    return {
        "ok": True,
        "layout_dir": str(dest),
        "manifest_digest": image.manifest_digest,
        "blobs": sorted(exported),
        "oci_layout_version": "1.0.0",
    }

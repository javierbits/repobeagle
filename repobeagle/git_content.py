"""Git blob identity and bounded GitHub source archive verification."""

import gzip
import hashlib
import re
import tarfile
import tempfile


def blob_hashes(stream, size):
    git = hashlib.sha1(f"blob {size}\0".encode(), usedforsecurity=False)
    raw = hashlib.sha256()
    count = 0
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        git.update(block)
        raw.update(block)
        count += len(block)
    if count != size:
        raise ValueError("Git blob length mismatch")
    return "git-sha1:" + git.hexdigest(), "sha256:" + raw.hexdigest()


def verify_archive(path, repo, commit, transport, limit=256 << 20):
    """Trust GitHub's HTTPS mapping of commit to tree. Never extract paths."""
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("invalid Git identity")
    api = f"https://api.github.com/repos/{repo}/git"
    doc = transport.fetch_json(f"{api}/commits/{commit}")
    tree = doc["tree"]["sha"]
    if doc["sha"] != commit or not re.fullmatch("[0-9a-f]{40}", tree):
        raise ValueError("commit mismatch")
    data = transport.fetch_json(f"{api}/trees/{tree}?recursive=1")
    if data["sha"] != tree or data.get("truncated") is not False:
        raise ValueError("incomplete tree")
    expected = {}
    for item in data["tree"]:
        name = item["path"]
        if name in expected or not name or any(x in ("", ".", "..") for x in name.split("/")):
            raise ValueError("invalid tree path")
        if (item["type"], item["mode"]) not in (
            ("tree", "040000"),
            ("blob", "100644"),
            ("blob", "100755"),
        ):
            raise ValueError("unsupported Git entry")
        expected[name] = item
    prefix = repo.split("/")[1] + "-" + commit
    # Bound decompression including padding, reject appended tar members.
    with gzip.open(path, "rb") as src, tempfile.TemporaryFile() as tmp:
        for chunk in iter(lambda: src.read(65536), b""):
            if tmp.tell() + len(chunk) > limit:
                raise ValueError("archive expansion limit")
            tmp.write(chunk)
        tmp.seek(0)
        with tarfile.open(fileobj=tmp, mode="r:") as archive:
            root = archive.next()
            if not root or root.name != prefix or not root.isdir() or not expected:
                raise ValueError("archive root mismatch")
            while (member := archive.next()) is not None:
                if not member.name.startswith(prefix + "/") or member.sparse is not None:
                    raise ValueError("unexpected archive entry")
                item = expected.pop(member.name[len(prefix) + 1 :])
                if member.isdir() and item["type"] == "tree" and not member.size:
                    continue
                if (
                    member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    or item["type"] != "blob"
                    or member.size != item["size"]
                    or bool(member.mode & 0o111) != (item["mode"] == "100755")
                ):
                    raise ValueError("archive metadata mismatch")
                oid, _ = blob_hashes(archive.extractfile(member), member.size)
                if oid != "git-sha1:" + item["sha"]:
                    raise ValueError("archive blob mismatch")
            tmp.seek(archive.offset)
            if expected or any(any(block) for block in iter(lambda: tmp.read(65536), b"")):
                raise ValueError("missing entries or trailing data")
    return tree


def reconciled_archive(manifest):
    """Require the same pinned GitHub provenance on offline and receipt paths."""
    repo = manifest.target_id
    commit = manifest.resolved_revision
    selection = manifest.selection
    url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
    return (
        isinstance(selection, dict)
        and bool(re.fullmatch(r"[\w.-]+/[\w.-]+", repo))
        and bool(re.fullmatch("[0-9a-f]{40}", commit))
        and manifest.origin.removesuffix(".git") == f"https://github.com/{repo}"
        and selection.get("content_verification") == "github-tree"
        and selection.get("provider_archive_supported") is True
        and selection.get("revision") == commit
        and selection.get("archive_url") == url
        and bool(re.fullmatch("[0-9a-f]{40}", str(selection.get("tree_oid"))))
        and len(manifest.entries) == 1
        and manifest.entries[0].object_ref == url
        and manifest.entries[0].digest_algorithm == "sha256"
    )

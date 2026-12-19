#!/usr/bin/env python3
"""T10: immutable acquisition, quarantine store, resume and incremental model headers."""

import hashlib
import io
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from safety_fakes import FakeRangeServer, FakeTransport

import repobeagle.acquire as acq
import repobeagle.fetch as fetch_mod
import repobeagle.store as store_mod
import repobeagle.transport as transport_mod
from repobeagle.budgets import Budget
from repobeagle.contracts import Manifest, ManifestEntry
from repobeagle.decisions import decide
from repobeagle.policy_context import PolicyContext

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def manifest_for(
    files: dict[str, bytes], origin: str = "https://cdn.example.test/model"
) -> Manifest:
    entries = []
    for path, data in sorted(files.items()):
        entries.append(
            ManifestEntry(
                path=path,
                type="file",
                role="content",
                size=len(data),
                mode=0o644,
                digest=sha(data),
                digest_algorithm="sha256",
                source="fake",
                verification_scope="full",
                origin=origin,
                object_ref=f"{origin}/{path}",
            )
        )
    return Manifest(
        origin=origin,
        target_id="owner/model",
        resolved_revision="a" * 40,
        resolver="fake",
        resolver_version="1",
        platform={"os": "linux", "arch": "arm64"},
        selection={},
        entries=entries,
        dependencies=[],
        unresolved=[],
    )


for error, state, code in (
    (transport_mod.TransportError("http_error", "HTTP 403", status=403), "failed", "http_error"),
    (ValueError("commit mismatch"), "held", "INTEGRITY_MISMATCH"),
):
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.object(acq, "verify_archive", side_effect=error),
    ):
        archive = manifest_for({"archive.tar.gz": b"archive"})
        archive.resolver = "git"
        archive.selection["provider_archive_supported"] = True
        result = acq.stage_manifest(
            archive,
            FakeTransport(
                {f"{archive.origin}/archive.tar.gz": {"body": b"archive"}},
                allow={"cdn.example.test"},
            ),
            store_mod.Store(Path(tmp) / "state"),
            acq.AcquireRequest(
                scheme="git",
                origin=archive.origin,
                target_id=archive.target_id,
                action="download",
                paths=[],
                job_id="archive",
            ),
        )
        check(
            f"Git verification preserves {code} and withholds archive",
            result.state == state and result.gaps[-1]["code"] == code and not result.blobs,
            result.gaps,
        )


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    store = store_mod.Store(td / "state")
    check("state root is private 0700", oct((td / "state").stat().st_mode & 0o777) == "0o700")
    files = {"config.json": b'{"a":1}', "weights.bin": b"x" * 5000}
    man = manifest_for(files)
    transport = FakeTransport(
        {f"{man.origin}/{p}": {"body": data} for p, data in files.items()},
        allow={"cdn.example.test"},
    )
    req = acq.AcquireRequest(
        scheme="fake",
        origin=man.origin,
        target_id=man.target_id,
        action="download",
        paths=[],
        job_id="job1",
    )
    res = acq.stage_manifest(
        man, transport, store, req, budget=Budget.create({"transferred_bytes": 100000})
    )
    check("fresh acquisition verified", res.state == "verified" and len(res.blobs) == 2, res.gaps)
    check(
        "blobs are immutable content addressed",
        all(store.blob_exists(b["digest"]) for b in res.blobs),
    )
    check("manifest digest is stable", res.manifest_digest == man.digest())
    check(
        "provisional receipt published",
        res.provisional_receipt.get("manifest_digest") == man.digest(),
    )
    check(
        "stored blob is private 0600",
        all(oct(Path(b["path"]).stat().st_mode & 0o777) == "0o600" for b in res.blobs),
    )
    check(
        "re-verifying blob succeeds",
        all(store.verify_blob(b["digest"]).verified for b in res.blobs),
    )
    check(
        "job journal recorded transitions",
        [e["state"] for e in res.events][:5]
        == ["requested", "resolved", "preflight", "staged", "verified"],
    )

    # Dry run: resolves bounded metadata, never transfers payload
    dry_transport = FakeTransport(
        {f"{man.origin}/{p}": {"body": data} for p, data in files.items()},
        allow={"cdn.example.test"},
    )
    dry = acq.stage_manifest(
        man,
        dry_transport,
        store,
        acq.AcquireRequest(
            scheme="fake", origin=man.origin, target_id=man.target_id, dry_run=True, job_id="dry"
        ),
    )
    check(
        "dry run does not transfer payload",
        dry.state == "preflight" and not dry_transport.requests and len(dry.would_transfer) == 2,
    )
    check(
        "dry run exposes estimate",
        dry.estimate.get("selected_count") == 2
        and dry.estimate.get("known_bytes") == sum(map(len, files.values())),
    )

    # Wrong digest refuses promotion and holds
    bad_files = {"config.json": b'{"a":1}'}
    bad_man = manifest_for(bad_files)
    bad_transport = FakeTransport(
        {f"{bad_man.origin}/config.json": {"body": b"tampered"}}, allow={"cdn.example.test"}
    )
    bad = acq.stage_manifest(
        bad_man,
        bad_transport,
        store,
        acq.AcquireRequest(scheme="fake", origin=bad_man.origin, target_id="x", job_id="bad"),
    )
    check(
        "wrong digest holds acquisition",
        bad.state == "held" and any(g["code"] == "INTEGRITY_MISMATCH" for g in bad.gaps),
    )

    # Destination already exists: promotion refuses and original unchanged
    dest = td / "dest"
    dest.mkdir()
    (dest / "config.json").write_text("original")
    decision = acq.decide if False else None
    policy = PolicyContext(consumer=True, enforcement="enforced")
    facts = {
        "checks": {
            c: {"status": "complete"}
            for c in ("inventory", "identity", "verified-snapshot", "editor-surface")
        },
        "findings": [],
        "identity": {"verified": True},
        "integrity": {"status": "complete"},
        "coverage": {
            d: {"eligible": 1, "inspected": 1, "partial": 0, "skipped": 0, "failed": 0}
            for d in ("manifest", "text", "archive", "model", "payload", "dependency")
        },
    }
    open_dec = decide("open", {"digest": res.manifest_digest}, facts, policy, 1_700_000_000.0)
    try:
        acq.promote(res, open_dec, dest, store)
        check("destination exists refuses promotion", False)
    except acq.AcquireError as ex:
        check("destination exists refuses promotion", ex.code == "destination_exists")
    check("original destination unchanged", (dest / "config.json").read_text() == "original")
    # Download ALLOW never authorizes promotion
    download_facts = dict(facts)
    download_facts["checks"] = {
        c: {"status": "complete"}
        for c in ("origin-transfer-policy", "safe-staging", "resource-budget", "bounded-selection")
    }
    download_dec = decide(
        "download", {"digest": res.manifest_digest}, download_facts, policy, 1_700_000_000.0
    )
    check("download decision allows quarantine", download_dec.outcome == "ALLOW")
    try:
        acq.promote(res, download_dec, td / "dest2", store)
        check("quarantine ALLOW never authorizes promotion", False)
    except acq.AcquireError as ex:
        check("quarantine ALLOW never authorizes promotion", ex.code == "held")
    # Valid promotion to fresh destination
    promoted = acq.promote(res, open_dec, td / "dest-ok", store)
    check(
        "promotion writes verified bytes without overwrite",
        len(promoted) == 2
        and (td / "dest-ok" / "config.json").read_bytes() == files["config.json"],
    )

    # Interrupted transfer then resume with validated range
    resume_files = {"big.bin": b"0123456789" * 100}
    rman = manifest_for(resume_files)
    url = f"{rman.origin}/big.bin"
    data = resume_files["big.bin"]

    class ResumeTransport:
        def __init__(self, ignore_ranges=False):
            self.requests = []
            self.ignore_ranges = ignore_ranges

        def fetch(self, u, **kw):
            br = kw.get("byte_range")
            self.requests.append((u, br))
            if br is None:
                return transport_mod.Response(200, {}, data, u, len(data))
            start, end = br
            if self.ignore_ranges or start == 0:
                return transport_mod.Response(
                    200, {}, data[: end + 1], u, min(len(data), end + 1), range_ignored=True
                )
            chunk = data[start : end + 1]
            return transport_mod.Response(
                206,
                {"Content-Range": f"bytes {start}-{start + len(chunk) - 1}/{len(data)}"},
                chunk,
                u,
                len(chunk),
                content_range=(start, start + len(chunk) - 1, len(data)),
            )

    # Simulate interrupted job: partial staging file with first half bytes
    part = acq._partial_path(store, "resume1", "big.bin")
    part.parent.mkdir(parents=True, exist_ok=True)
    part.write_bytes(data[:500])
    rt = ResumeTransport()
    rres = acq.stage_manifest(
        rman,
        rt,
        store,
        acq.AcquireRequest(scheme="fake", origin=rman.origin, target_id="x", job_id="resume1"),
        resume=True,
    )
    check("resume completes verified acquisition", rres.state == "verified", rres.gaps)
    check(
        "resume requested only the missing range",
        rt.requests and rt.requests[0][1] == (500, len(data) - 1),
    )
    # Server ignoring range restarts digest over persisted bytes
    part2 = acq._partial_path(store, "resume2", "big.bin")
    part2.parent.mkdir(parents=True, exist_ok=True)
    part2.write_bytes(data[:500])
    rt2 = ResumeTransport(ignore_ranges=True)
    rres2 = acq.stage_manifest(
        rman,
        rt2,
        store,
        acq.AcquireRequest(scheme="fake", origin=rman.origin, target_id="x", job_id="resume2"),
        resume=True,
    )
    check(
        "ignored range restarts instead of appending suffix", rres2.state == "verified", rres2.gaps
    )

    # Changed object (wrong total/digest) holds
    class ChangedTransport:
        def fetch(self, u, **kw):
            return transport_mod.Response(200, {}, b"changed", u, 7)

    cman = manifest_for({"big.bin": data})
    cres = acq.stage_manifest(
        cman,
        ChangedTransport(),
        store,
        acq.AcquireRequest(scheme="fake", origin=cman.origin, target_id="x", job_id="changed"),
    )
    check(
        "changed bytes hold acquisition",
        cres.state == "held" and any(g["code"] == "INTEGRITY_MISMATCH" for g in cres.gaps),
    )

    # Budget exceeded (exact limit +1)
    b_lim = Budget.create({"transferred_bytes": 10})
    lim_res = acq.stage_manifest(
        man,
        FakeTransport(
            {f"{man.origin}/{p}": {"body": d} for p, d in files.items()}, allow={"cdn.example.test"}
        ),
        store,
        acq.AcquireRequest(scheme="fake", origin=man.origin, target_id="x", job_id="lim"),
        budget=b_lim,
    )
    check(
        "over-budget acquisition refuses before transfer",
        lim_res.state == "refused" and any(g["code"] == "BUDGET_EXHAUSTED" for g in lim_res.gaps),
    )

    # Duplicate destination / concurrent publish is safe
    rec1 = store.put_bytes(b"same")
    rec2 = store.put_bytes(b"same")
    check(
        "duplicate publish keeps one immutable blob",
        rec1.digest == rec2.digest and store.verify_blob(rec1.digest).verified,
    )

    # Cleanup abandoned staging
    stale = store.staging / "old"
    stale.mkdir(mode=0o700)
    old_t = store.clock() - 7200
    os.utime(stale, (old_t, old_t))
    cleaned = store.cleanup_abandoned(3600)
    check(
        "abandoned staging is cleaned without touching blobs",
        cleaned["removed_staging"] >= 1 and store.blob_exists(rec1.digest),
    )

    # Transport origin/redirect/range validation
    pol = transport_mod.FetchPolicy(allowed_hosts={"public.example"}, deny_private=False)
    tr = transport_mod.Transport(
        policy=pol, credential_for=lambda h, s: "tok" if h == "public.example" else None
    )
    try:
        transport_mod.validate_url("https://evil.example/x", pol)
        check("transport rejects host outside allowlist", False)
    except transport_mod.TransportError as ex:
        check("transport rejects host outside allowlist", ex.code == "host_denied")
    try:
        transport_mod.validate_url("http://public.example/x", pol)
        check("transport rejects plain http by default", False)
    except transport_mod.TransportError as ex:
        check("transport rejects plain http by default", ex.code == "tls_required")
    try:
        transport_mod.validate_url(
            "https://127.0.0.1/x",
            transport_mod.FetchPolicy(deny_private=True),
            resolver=lambda h, p: ["127.0.0.1"],
        )
        check("transport denies private network destinations", False)
    except transport_mod.TransportError as ex:
        check("transport denies private network destinations", ex.code == "private_network_denied")
    try:
        transport_mod.validate_url("https://user:pass@public.example/x", pol)
        check("transport rejects credential-bearing URLs", False)
    except transport_mod.TransportError as ex:
        check("transport rejects credential-bearing URLs", ex.code == "credential_url")

    # Redirect hop validation: redirect to disallowed host is rejected
    def redirect_opener(req, timeout=None):
        raise transport_mod.urllib.error.HTTPError(
            req.full_url, 302, "found", {"Location": "https://evil.example/x"}, io.BytesIO(b"")
        )

    tr_red = transport_mod.Transport(policy=pol, opener=redirect_opener)
    try:
        tr_red.fetch("https://public.example/x")
        check("redirect to disallowed host rejected", False)
    except transport_mod.TransportError as ex:
        check("redirect to disallowed host rejected", ex.code == "host_denied")

    # Incremental model headers: ideal 32 MiB GGUF prefix costs exactly 32 MiB body bytes
    cache_clear = fetch_mod._RANGE_CACHE.clear
    cache_clear()
    total = 32 * 1024 * 1024
    server = FakeRangeServer({"big.gguf": b"G" * total})
    calls = []

    class RangeResp:
        def __init__(self, resp):
            self.status = resp.status
            self.headers = resp.headers
            self._body = resp.body
            self._pos = 0

        def read(self, n=-1):
            if n < 0:
                out = self._body[self._pos :]
                self._pos = len(self._body)
                return out
            out = self._body[self._pos : self._pos + n]
            self._pos += len(out)
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        calls.append(dict(req.headers))
        url = req.full_url
        return RangeResp(server.fetch(url, dict(req.headers)))

    orig_urlopen = fetch_mod.urllib.request.urlopen
    orig_parse = fetch_mod.parse_header
    fetch_mod.urllib.request.urlopen = fake_urlopen
    try:
        # Header parser reports incomplete until the full 32 MiB prefix is held.
        fetch_mod.parse_header = lambda buf, limit=0: (
            (None, 0, True, None) if len(buf) >= total else (None, len(buf), False, None)
        )
        model_dir = td / "model"
        model_dir.mkdir()
        pointer = (
            f"version https://git-lfs.github.com/spec/v1\noid sha256:{'a' * 64}\nsize {total}\n"
        )
        (model_dir / "big.gguf").write_text(pointer)
        orig_download = fetch_mod._lfs_download
        fetch_mod._lfs_download = lambda base, oid, size, timeout=30: (
            "https://cdn.example.test/big.gguf",
            {},
        )
        try:
            done = fetch_mod.materialize_model_headers(
                model_dir, "https://huggingface.co/owner/model"
            )
        finally:
            fetch_mod._lfs_download = orig_download
        check("GGUF header materialized", done == 1)
        check(
            "ideal 32 MiB GGUF prefix costs 32 MiB of body bytes",
            server.body_bytes == total,
            f"body_bytes={server.body_bytes} requests={len(server.requests)}",
        )
        check(
            "ranges are disjoint and increasing",
            [r[1] for r in server.requests]
            == [
                f"bytes=0-{1 * 1024 * 1024 - 1}",
                f"bytes={1 * 1024 * 1024}-{4 * 1024 * 1024 - 1}",
                f"bytes={4 * 1024 * 1024}-{16 * 1024 * 1024 - 1}",
                f"bytes={16 * 1024 * 1024}-{32 * 1024 * 1024 - 1}",
            ],
            str([r[1] for r in server.requests]),
        )
        # Early stop when header completes at 4 MiB
        calls.clear()
        server2 = FakeRangeServer({"big.gguf": b"G" * total})
        fetch_mod.urllib.request.urlopen = lambda req, timeout=None: RangeResp(
            server2.fetch(req.full_url, dict(req.headers))
        )
        fetch_mod.parse_header = lambda buf, limit=0: (
            (None, 0, True, None) if len(buf) >= 4 * 1024 * 1024 else (None, len(buf), False, None)
        )
        model_dir2 = td / "model2"
        model_dir2.mkdir()
        (model_dir2 / "big.gguf").write_text(pointer)
        fetch_mod._lfs_download = lambda base, oid, size, timeout=30: (
            "https://cdn.example.test/big.gguf",
            {},
        )
        try:
            fetch_mod.materialize_model_headers(model_dir2, "https://huggingface.co/owner/model")
        finally:
            fetch_mod._lfs_download = orig_download
        check(
            "GGUF stops early when header completes",
            server2.body_bytes == 4 * 1024 * 1024,
            f"bytes={server2.body_bytes}",
        )
    finally:
        fetch_mod.urllib.request.urlopen = orig_urlopen
        fetch_mod.parse_header = orig_parse

# A split model's first shard gets priority even if another GGUF sorts earlier.
# Completed small headers may extend the normal count, up to the hard cap.
with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    header = b"GGUF" + (3).to_bytes(4, "little") + bytes(16)
    for ignored, expected in ((False, 2), (True, 2), (False, 1)):
        names = ["a.gguf", "model-00001-of-00002.gguf", "model-00002-of-00002.gguf"]
        for i, name in enumerate(names):
            (root / name).write_text(
                f"version https://git-lfs.github.com/spec/v1\noid sha256:{i:064x}\nsize 100\n"
            )
        with (
            patch.object(fetch_mod, "MODEL_HEADER_MAX_FILES", 1),
            patch.object(fetch_mod, "MODEL_HEADER_HARD_MAX_FILES", 2),
            patch.object(
                fetch_mod, "MODEL_HEADER_SMALL_BYTES", len(header) if expected == 2 else 1
            ),
            patch.object(fetch_mod, "_lfs_download", return_value=("https://cdn.example", {})),
            patch.object(
                fetch_mod, "_lfs_range", return_value=(header, {"range_ignored": ignored})
            ),
        ):
            count = fetch_mod.materialize_model_headers(root, "https://huggingface.co/owner/model")
        check(
            f"first shard priority and bounded header count (ignored={ignored}, expected={expected})",
            count == expected
            and (root / names[1]).read_bytes() == header
            and (root / names[2]).read_bytes().startswith(b"version "),
        )

sys.exit(fail)

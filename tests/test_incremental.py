#!/usr/bin/env python3
"""T24: incremental fact cache, reverse dependencies, adaptive scheduler and reuse."""

import hashlib
import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.cachefacts as cf
import repobeagle.modelmeta as modelmeta
import repobeagle.oci_adapter as oci
import repobeagle.transport as transport_mod
from repobeagle.scheduler import Scheduler, Task

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def gguf(kv: list[tuple[str, str]]) -> bytes:
    body = b""
    for k, v in kv:
        kb, vb = k.encode(), v.encode()
        body += (
            struct.pack("<Q", len(kb)) + kb + struct.pack("<I", 8) + struct.pack("<Q", len(vb)) + vb
        )
    return b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 0) + struct.pack("<Q", len(kv)) + body


# --- 50,000-file synthetic repository, 12 leaf edits ------------------------------------
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    files = {f"src/file{i:05d}.txt": f"leaf content {i}\n".encode() for i in range(50000)}
    items = [{"path": p, "data": d} for p, d in files.items()]
    t0 = time.perf_counter()
    first = cache.analyze_many(
        "repo",
        items,
        parser="leaf",
        parser_version="1",
        settings={"limit": 100},
        env={"py": "3.12"},
    )
    first_seconds = time.perf_counter() - t0
    check(
        "50k-file initial pass populates facts",
        len(first) == 50000 and not any(r["hit"] for r in first) and cache.stats["misses"] == 50000,
    )
    for i in range(0, 12):
        files[f"src/file{i:05d}.txt"] = f"edited {i}\n".encode()
    items2 = [{"path": p, "data": files[p]} for p in sorted(files)]
    second = cache.analyze_many(
        "repo",
        items2,
        parser="leaf",
        parser_version="1",
        settings={"limit": 100},
        env={"py": "3.12"},
    )
    hits = sum(1 for r in second if r["hit"])
    misses = sum(1 for r in second if not r["hit"])
    check(
        "12 leaf edits reuse 49,988 unchanged parser facts",
        hits == 49988 and misses == 12,
        (hits, misses),
    )
    check(
        "hit/miss reasons recorded locally",
        cache.stats["hit_reasons"].get("path_unchanged") == 49988
        and cache.stats["miss_reasons"].get("content_changed") == 12,
        cache.stats,
    )
    check(
        "bytes avoided and time by stage recorded without telemetry",
        cache.stats["bytes_avoided"] > 0
        and cache.stats["time_by_stage"].get("leaf", 0) >= 0
        and cache.integrity_check(),
        cache.stats,
    )
    check(
        "fact cache directory/db are private",
        oct(cache.root.stat().st_mode & 0o777) == "0o700"
        and oct(cache.db_path.stat().st_mode & 0o777) == "0o600",
    )
    print(f"INFO 50k initial pass {first_seconds:.2f}s; second pass reused {hits} facts")

# --- shared config invalidation measured separately ------------------------------------
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    cfg_old = cf.digest_json({"strict": False})
    cfg_new = cf.digest_json({"strict": True})
    for i in range(100):
        cache.analyze_path(
            "ws",
            f"src/dep{i}.py",
            b"x=1\n",
            role="source",
            config_digest=cfg_old,
            parser="py",
            parser_version="1",
        )
        cache.add_dependency("ws", f"path:src/dep{i}.py", "config:pyproject.toml", "config")
    for i in range(100):
        cache.analyze_path(
            "ws",
            f"docs/doc{i}.md",
            b"doc\n",
            role="source",
            config_digest=cfg_old,
            parser="md",
            parser_version="1",
        )
    closure = cache.invalidate_dependency("ws", "config:pyproject.toml")
    check(
        "shared config edit maps to exactly dependent paths",
        len(closure["affected"]) == 100 and closure["full_recompute"] is False,
        closure,
    )
    dep_results = [
        cache.analyze_path(
            "ws",
            f"src/dep{i}.py",
            b"x=1\n",
            role="source",
            config_digest=cfg_new,
            parser="py",
            parser_version="1",
        )
        for i in range(100)
    ]
    doc_results = [
        cache.analyze_path(
            "ws",
            f"docs/doc{i}.md",
            b"doc\n",
            role="source",
            config_digest=cfg_old,
            parser="md",
            parser_version="1",
        )
        for i in range(100)
    ]
    check(
        "config-dependent paths recompute on config change",
        all(not r["hit"] and r["reason"] == "config_changed" for r in dep_results),
        dep_results[:1],
    )
    check("unrelated paths remain hits after config change", all(r["hit"] for r in doc_results))
    # reverse dependency chain + uncertain kind triggers full recompute
    cache.add_dependency("ws", "path:src/start.py", "path:src/dep0.py", "startup")
    cache.add_dependency("ws", "summary:repo", "path:src/start.py", "startup")
    chain = cache.affected("ws", ["config:pyproject.toml"])
    check(
        "reverse dependency closure is transitive",
        "summary:repo" in chain["affected"] and "path:src/dep0.py" in chain["affected"],
        chain,
    )
    cache.add_dependency("ws", "summary:repo", "mystery:x", "unknown-kind")
    check(
        "uncertain dependency falls back to full recompute",
        cache.affected("ws", ["mystery:x"])["full_recompute"] is True,
    )

# --- path-only moves, parser upgrades, settings/env changes ---------------------------
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    cache.analyze_path(
        "ws",
        "a.txt",
        b"same bytes",
        role="source",
        parser="txt",
        parser_version="1",
        settings={"s": 1},
        env={"e": 1},
    )
    cache.analyze_path(
        "ws",
        "b.txt",
        b"old bytes",
        role="source",
        parser="txt",
        parser_version="1",
        settings={"s": 1},
        env={"e": 1},
    )
    rec = cache.reconcile("ws", ["moved.txt", "b.txt"])
    check(
        "reconcile reports deleted and present paths",
        rec["removed"] == ["a.txt"] and "b.txt" in rec["present"],
    )
    moved = cache.analyze_path(
        "ws",
        "moved.txt",
        b"same bytes",
        role="source",
        parser="txt",
        parser_version="1",
        settings={"s": 1},
        env={"e": 1},
    )
    check(
        "path-only move reuses immutable blob fact",
        moved["hit"]
        and moved["reason"] == "path_moved_blob_reused"
        and moved["bytes_avoided"] == len(b"same bytes"),
        moved,
    )
    up = cache.analyze_path(
        "ws",
        "b.txt",
        b"old bytes",
        role="source",
        parser="txt",
        parser_version="2",
        settings={"s": 1},
        env={"e": 1},
    )
    check(
        "tool/parser upgrade invalidates fact",
        not up["hit"] and up["reason"] == "parser_upgrade",
        up,
    )
    limit = cache.analyze_path(
        "ws",
        "b.txt",
        b"old bytes",
        role="source",
        parser="txt",
        parser_version="2",
        settings={"s": 2},
        env={"e": 1},
    )
    check(
        "limit/settings change invalidates fact",
        not limit["hit"] and limit["reason"] == "settings_changed",
        limit,
    )
    envc = cache.analyze_path(
        "ws",
        "b.txt",
        b"old bytes",
        role="source",
        parser="txt",
        parser_version="2",
        settings={"s": 2},
        env={"e": 2},
    )
    check(
        "environment change invalidates fact",
        not envc["hit"] and envc["reason"] == "env_changed",
        envc,
    )
    check(
        "unchanged after changes hits",
        cache.analyze_path(
            "ws",
            "b.txt",
            b"old bytes",
            role="source",
            parser="txt",
            parser_version="2",
            settings={"s": 2},
            env={"e": 2},
        )["hit"],
    )

# --- interrupted writes, corrupt entries, concurrent readers ---------------------------
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    cache.analyze_path("ws", "p.txt", b"v1", parser="p", parser_version="1")
    # An interrupted uncommitted writer leaves no visible partial row.
    conn = cache._connect()
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "INSERT OR REPLACE INTO path_facts(workspace, path, role, config_digest, context_digest, blob_digest, kind, parser_version, settings_digest, env_digest, fact_json, size, updated_at) VALUES('ws','p.txt','source','','','sha256:x','p','1','','','{\"bad\":',0,0)"
    )
    conn.close()
    after = cache.get_path_fact("ws", "p.txt", "source")
    check(
        "interrupted cache write does not expose partial row",
        after is not None
        and json.loads(after["fact_json"]) == {"sha256": cf.digest_bytes(b"v1"), "size": 2},
        after,
    )
    # Corrupt stored fact JSON is treated as a miss and recomputed.
    conn = cache._connect()
    conn.execute("UPDATE path_facts SET fact_json='{broken' WHERE workspace='ws' AND path='p.txt'")
    conn.close()
    fixed = cache.analyze_path("ws", "p.txt", b"v1", parser="p", parser_version="1")
    check("corrupt fact recomputed", not fixed["hit"] and fixed["reason"] == "corrupt_fact", fixed)
    # Concurrent readers and a writer stay consistent.
    errors = []

    def reader(i):
        try:
            for j in range(30):
                cache.analyze_path(
                    "ws", f"r{i}-{j}.txt", f"data {i}-{j}".encode(), parser="p", parser_version="1"
                )
        except Exception as ex:
            errors.append(ex)

    threads = [threading.Thread(target=reader, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    check(
        "concurrent readers/writers stay consistent",
        not errors and cache.integrity_check(),
        errors[:1],
    )


# --- normalized full vs incremental vs single-worker vs parallel -----------------------
def analyze_set(files, parser_version="1", settings=None):
    return sorted(
        (p, cf.digest_bytes(d), parser_version, json.dumps(settings or {}, sort_keys=True))
        for p, d in files.items()
    )


base_files = {f"f{i}.txt": f"v{i}".encode() for i in range(64)}
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    full = [
        cache.analyze_path("cmp", p, d, parser="leaf", parser_version="1")["fact"]
        for p, d in sorted(base_files.items())
    ]
    edited = dict(base_files)
    for i in range(4):
        edited[f"f{i}.txt"] = f"edited{i}".encode()
    single = Scheduler(jobs=1)
    tasks_single = [
        Task(
            fn=cache.analyze_path,
            args=("cmp", p, d),
            kwargs={"parser": "leaf", "parser_version": "1"},
            item=p,
            kind="cpu",
        )
        for p, d in sorted(edited.items())
    ]
    single_res = [t.result["fact"] for t in single.run(tasks_single)]
    parallel = Scheduler(jobs=4)
    cache2 = cf.FactCache(Path(td) / "inc2")
    tasks_parallel = [
        Task(
            fn=cache2.analyze_path,
            args=("cmp", p, d),
            kwargs={"parser": "leaf", "parser_version": "1"},
            item=p,
            kind="cpu",
        )
        for p, d in sorted(edited.items())
    ]
    parallel_res = [t.result["fact"] for t in parallel.run(tasks_parallel)]
    check(
        "incremental, single-worker and parallel outputs normalize identically",
        single_res == parallel_res and len(single_res) == 64,
    )
    check(
        "incremental run reuses 60 of 64 facts",
        sum(1 for t in single_res if t) == 64
        and single.stats["tasks"] == 64
        and cache.stats["hits"] >= 60,
        cache.stats,
    )
    check("full baseline has same fact shape", len(full) == 64 and all("sha256" in f for f in full))

# --- repeated model headers and one changed shard --------------------------------------
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    header = gguf([("general.architecture", "llama"), ("general.name", "test")])

    def parse_model(b):
        meta, consumed, complete, err = modelmeta.parse_header(b)
        return {"metadata": meta, "consumed": consumed, "complete": complete, "error": err}

    h1 = cache.analyze_path(
        "models",
        "model-a/header",
        header,
        role="model-header",
        parser="gguf-header",
        parser_version="1",
        analyze=parse_model,
    )
    h2 = cache.analyze_path(
        "models",
        "model-b/header",
        header,
        role="model-header",
        parser="gguf-header",
        parser_version="1",
        analyze=parse_model,
    )
    check(
        "repeated model header reuses parsed fact across artifacts",
        not h1["hit"]
        and h2["hit"]
        and h2["reason"] == "path_moved_blob_reused"
        and h2["fact"]["complete"] is True,
        h2,
    )
    shards = {
        f"model/shard-{i:02d}.gguf": gguf([("shard", str(i)), ("general.name", "m")])
        for i in range(12)
    }
    items = [{"path": p, "data": d} for p, d in sorted(shards.items())]
    first = cache.analyze_many(
        "models",
        items,
        role="model-header",
        parser="gguf-header",
        parser_version="1",
        analyze=parse_model,
    )
    shards["model/shard-05.gguf"] = gguf([("shard", "changed"), ("general.name", "m")])
    items2 = [{"path": p, "data": d} for p, d in sorted(shards.items())]
    second = cache.analyze_many(
        "models",
        items2,
        role="model-header",
        parser="gguf-header",
        parser_version="1",
        analyze=parse_model,
    )
    check(
        "one changed shard reparses only that shard",
        sum(1 for r in second if r["hit"]) == 11 and sum(1 for r in second if not r["hit"]) == 1,
        second,
    )


# --- OCI layer reuse across images, one changed layer ---------------------------------
def tar_layer(files: dict[str, bytes]) -> bytes:
    import gzip

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return gzip.compress(buf.getvalue())


class BlobOnly:
    def __init__(self, blobs):
        self.blobs = blobs
        self.requests = []

    def fetch(self, url, *, headers=None, timeout=30, max_bytes=None, **kwargs):
        return self.request(url, headers=headers, timeout=timeout)

    def request(self, url, headers=None, timeout=30):
        self.requests.append(url)
        digest = url.rsplit("/blobs/", 1)[-1]
        data = self.blobs[digest]
        return transport_mod.Response(200, {}, data, url, len(data))


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


l1 = tar_layer({"base/a.txt": b"a"})
l2 = tar_layer({"app/b.txt": b"b"})
l3 = tar_layer({"app/b.txt": b"b-changed"})
blobs = {sha(l1): l1, sha(l2): l2, sha(l3): l3}
reg = oci.OCIRegistry(BlobOnly(blobs))
img1 = oci.OCIImage(
    ref=oci.OCIRef("registry.test", "repo/img"),
    index_digest=None,
    manifest_digest="sha256:" + "1" * 64,
    manifest={},
    config={},
    config_digest="sha256:" + "2" * 64,
    platform={},
    layers=[
        {"digest": sha(l1), "size": len(l1), "mediaType": oci.MEDIA_LAYER_GZIP},
        {"digest": sha(l2), "size": len(l2), "mediaType": oci.MEDIA_LAYER_GZIP},
    ],
    provenance={"runtime": {}},
)
img2 = oci.OCIImage(
    ref=oci.OCIRef("registry.test", "repo/img"),
    index_digest=None,
    manifest_digest="sha256:" + "3" * 64,
    manifest={},
    config={},
    config_digest="sha256:" + "4" * 64,
    platform={},
    layers=[
        {"digest": sha(l1), "size": len(l1), "mediaType": oci.MEDIA_LAYER_GZIP},
        {"digest": sha(l3), "size": len(l3), "mediaType": oci.MEDIA_LAYER_GZIP},
    ],
    provenance={"runtime": {}},
)
with tempfile.TemporaryDirectory() as td:
    cache = cf.FactCache(Path(td) / "inc")
    res1 = oci.inspect_layers(img1, reg, fact_cache=cache)
    res2 = oci.inspect_layers(img2, reg, fact_cache=cache)
    res2_uncached = oci.inspect_layers(img2, reg)
    check(
        "OCI layer reuse hits unchanged layer and parses changed layer",
        res1["cache"]["misses"] == 2
        and res2["cache"]["hits"] == 1
        and res2["cache"]["misses"] == 1,
        (res1["cache"], res2["cache"]),
    )
    check(
        "cached OCI layer result matches uncached result",
        res2["final_files"] == res2_uncached["final_files"]
        and res2["packages"] == res2_uncached["packages"]
        and res2["sensitive_historical"] == res2_uncached["sensitive_historical"],
    )
    check(
        "changed layer content reflected in final files",
        res1["final_files"]["app/b.txt"]["sha256"] != res2["final_files"]["app/b.txt"]["sha256"],
    )


# --- scheduler: adaptive concurrency, queues, retries, coalescing, deadline ------------
def sleep_task(x, delay=0.04):
    time.sleep(delay)
    return x * 2


# parallel faster than single worker; starts conservatively and adapts
t0 = time.perf_counter()
r_single = Scheduler(jobs=1).run([Task(fn=sleep_task, args=(i,)) for i in range(8)])
single_time = time.perf_counter() - t0
s_par = Scheduler(jobs=4)
t0 = time.perf_counter()
r_par = s_par.run([Task(fn=sleep_task, args=(i,)) for i in range(8)])
parallel_time = time.perf_counter() - t0
check(
    "single-worker and parallel results match stable input order",
    [t.result for t in r_single] == [t.result for t in r_par] == [i * 2 for i in range(8)],
)
check(
    "scheduler starts conservatively and adapts to max workers",
    s_par.stats["initial_limit"] == 2
    and s_par.stats["worker_peak"] <= 4
    and s_par.stats["limit_changes"] >= 1
    and s_par.stats["worker_peak"] >= 2,
    s_par.stats,
)
check(
    "parallel scheduler is faster than single worker",
    parallel_time < single_time * 0.85,
    (single_time, parallel_time),
)
check(
    "time by stage and order stats recorded",
    s_par.stats["time_by_stage"].get("cpu", 0) > 0 and s_par.stats["executed"] == 8,
)

# per-origin network queue and disk queue
active_lock = threading.Lock()
active = {"a": 0, "a_peak": 0, "disk": 0, "disk_peak": 0}


def origin_task(origin):
    with active_lock:
        active[origin] = active.get(origin, 0) + 1
        active[origin + "_peak"] = max(active.get(origin + "_peak", 0), active[origin])
    time.sleep(0.03)
    with active_lock:
        active[origin] -= 1
    return origin


s_net = Scheduler(jobs=4, max_per_origin=2, max_network=4)
res_net = s_net.run(
    [Task(fn=origin_task, args=("a",), kind="network", origin="a") for _ in range(6)]
)
check(
    "per-origin network queue bounded",
    s_net.stats["origin_peaks"].get("a") == 2 and len(res_net) == 6,
    s_net.stats["origin_peaks"],
)


def disk_task():
    with active_lock:
        active["disk"] += 1
        active["disk_peak"] = max(active["disk_peak"], active["disk"])
    time.sleep(0.02)
    with active_lock:
        active["disk"] -= 1
    return "d"


s_disk = Scheduler(jobs=4, max_disk=1)
s_disk.run([Task(fn=disk_task, kind="disk") for _ in range(4)])
check("disk queue serialized", active["disk_peak"] == 1, active)

# memory pressure reduces concurrency
pressure = {"on": False}
s_mem = Scheduler(jobs=4, memory_check=lambda: pressure["on"])
pressure["on"] = True
s_mem.run([Task(fn=sleep_task, args=(i, 0.02)) for i in range(6)])
check(
    "memory pressure reduces concurrency and is recorded",
    s_mem.stats["memory_reductions"] >= 1 and s_mem.limit == 1 and s_mem.stats["worker_peak"] <= 2,
    s_mem.stats,
)

# retries bounded
attempts = {"n": 0}


def flaky():
    attempts["n"] += 1
    if attempts["n"] < 3:
        raise RuntimeError("transient")
    return "ok"


s_retry = Scheduler(jobs=2)
r_retry = s_retry.run([Task(fn=flaky, retries=2)])
check(
    "retries bounded and recover transient failure",
    r_retry[0].status == "ok" and r_retry[0].attempts == 3 and s_retry.stats["retries"] == 2,
    r_retry[0],
)
s_fail = Scheduler(jobs=2)
r_fail = s_fail.run([Task(fn=lambda: (_ for _ in ()).throw(ValueError("permanent")), retries=1)])
check(
    "retries bounded on permanent failure",
    r_fail[0].status == "error" and r_fail[0].attempts == 2 and s_fail.stats["errors"] == 1,
    r_fail[0],
)

# coalescing concurrent identical requests
coalesce_calls = {"n": 0}
c_lock = threading.Lock()


def coalesced(key):
    with c_lock:
        coalesce_calls["n"] += 1
    time.sleep(0.05)
    return key + ":result"


s_co = Scheduler(jobs=4)
r_co = s_co.run([Task(fn=coalesced, args=("same",), coalesce_key="same") for _ in range(5)])
check(
    "concurrent identical requests coalesced",
    coalesce_calls["n"] == 1
    and s_co.stats["coalesced"] == 4
    and all(t.result == "same:result" for t in r_co),
    (coalesce_calls, s_co.stats["coalesced"]),
)
s_co2 = Scheduler(jobs=4)
r_co2 = s_co2.run(
    [
        Task(fn=coalesced, args=("a",), coalesce_key="a"),
        Task(fn=coalesced, args=("b",), coalesce_key="b"),
    ]
)
check(
    "distinct coalesce keys run independently",
    coalesce_calls["n"] == 3 and [t.result for t in r_co2] == ["a:result", "b:result"],
)


# deadline cancellation
def slow_cancel():
    time.sleep(0.3)
    return "late"


s_dead = Scheduler(jobs=2)
t0 = time.perf_counter()
r_dead = s_dead.run([Task(fn=slow_cancel) for _ in range(5)], deadline=time.monotonic() + 0.05)
elapsed = time.perf_counter() - t0
check(
    "deadline cancels pending work and returns promptly",
    elapsed < 1.5
    and s_dead.stats["cancelled"] >= 3
    and all(t.status == "cancelled" for t in r_dead),
    (elapsed, s_dead.stats, [t.status for t in r_dead]),
)
check("deadline sets cancellation event on tasks", all(t.cancel_event.is_set() for t in r_dead))

# streaming backpressure and input order
stream_active = {"n": 0, "peak": 0}
s_stream = Scheduler(jobs=4)


def stream_fn(x):
    stream_active["n"] += 1
    stream_active["peak"] = max(stream_active["peak"], stream_active["n"])
    time.sleep(0.005)
    stream_active["n"] -= 1
    return x * 3


streamed = list(s_stream.map_stream(range(20), stream_fn, max_pending=3))
check(
    "streaming map preserves order with bounded backpressure",
    streamed == [i * 3 for i in range(20)] and stream_active["peak"] <= 3,
    (streamed[:5], stream_active),
)

# batch uses the scheduler and records local stats
with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    listing = td / "targets.txt"
    listing.write_text("tests/fixtures/control-clean\n", encoding="utf-8")
    r = subprocess.run(
        [
            sys.executable,
            "repobeagle.py",
            "batch",
            str(listing),
            "--jobs",
            "2",
            "--json",
            str(td / "out"),
            "--no-docker",
            "--no-osv",
            "--no-trust",
            "--no-cache",
            "--no-color",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    doc = json.loads((td / "out" / "batch.json").read_text())
    check(
        "batch integrates adaptive scheduler stats",
        r.returncode == 0
        and doc["meta"]["scheduler"]["tasks"] == 1
        and doc["meta"]["scheduler"]["executed"] == 1,
        doc.get("meta"),
    )

sys.exit(fail)

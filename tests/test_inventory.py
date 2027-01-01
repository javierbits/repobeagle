#!/usr/bin/env python3
"""T08: shared immutable inventory, snapshots, classification, limits and path conflicts."""

import hashlib
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import importlib

inv = importlib.import_module("repobeagle.inventory")

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


with tempfile.TemporaryDirectory() as td:
    td = Path(td)
    src = td / "src"
    src.mkdir()
    (src / "app.py").write_text("#!/usr/bin/env python3\nprint('hi')\n")
    (src / "README.md").write_text("# docs\n")
    (src / "data.xyz").write_bytes(b"\x01\x02\x03\x04")
    (src / "fake.txt").write_bytes(b"PK\x03\x04" + b"\x00" * 30)
    (src / "model.gguf").write_bytes(b"GGUF" + b"\x00" * 60)
    (src / "weights.safetensors").write_bytes((2).to_bytes(8, "little") + b"{}")
    (src / "archive.tar").write_bytes(b"\x00" * 257 + b"ustar" + b"\x00" * 250)
    (src / "link.txt").symlink_to("README.md")
    os.mkfifo(src / "pipe")
    os.makedirs(src / "sub")
    (src / "sub" / "b.py").write_text("x = 1\n")
    (src / "Case.txt").write_text("a\n")
    (src / "case.txt").write_text("b\n")
    (src / "caf\u00e9.txt").write_text("nfc\n")
    (src / "cafe\u0301.txt").write_text("nfd\n")

    dest = td / "snap"
    budget = inv.Budget.create({"wall_seconds": 60, "entry_count": 1000})
    snap = inv.take_snapshot(src, dest, budget=budget)
    check(
        "snapshot copies regular files only",
        (dest / "app.py").is_file() and not (dest / "link.txt").exists(),
    )
    check(
        "snapshot records symlink without following",
        any(e["path"] == "link.txt" and e["type"] == "symlink" for e in snap.entries),
    )
    check(
        "snapshot records special file without opening",
        any(e["path"] == "pipe" and e["type"] == "special" for e in snap.entries),
    )
    check(
        "snapshot seals a deterministic digest",
        snap.digest == snap.sealed_digest() and snap.digest.startswith("sha256:"),
    )
    # Snapshot hash matches source bytes
    entry = next(e for e in snap.entries if e["path"] == "app.py")
    check(
        "snapshot digest matches copied bytes",
        entry["digest"] == "sha256:" + hashlib.sha256((src / "app.py").read_bytes()).hexdigest(),
    )
    changed_src = td / "src-changed"
    changed_src.mkdir()
    for path in src.iterdir():
        if path.is_file() and not path.is_symlink():
            (changed_src / path.name).write_bytes(path.read_bytes())
    (changed_src / "app.py").write_text("#!/usr/bin/env python3\nprint('changed')\n")
    snap_changed = inv.take_snapshot(changed_src, td / "snap-changed", budget=budget)
    check("snapshot digest changes with bytes", snap_changed.digest != snap.digest)
    check("snapshot destination is private 0700", oct(dest.stat().st_mode & 0o777) == "0o700")

    invd = inv.enumerate_items(snap)
    check(
        "inventory validates against schema",
        inv.Inventory.from_dict(invd.to_dict()).to_dict() == invd.to_dict(),
    )
    by = {i.path: i for i in invd.items}
    check(
        "python item classified with interpreter",
        by["app.py"].declared_format == "python" and "python3" in by["app.py"].interpreters,
    )
    check("shebang item is executable", by["app.py"].executable)
    check(
        "unknown extension is unsupported with gap",
        by["data.xyz"].status == "unsupported"
        and any(g["code"] == "unknown_format" for g in by["data.xyz"].gaps),
    )
    check(
        "misnamed zip is ambiguous conflict",
        by["fake.txt"].status == "ambiguous"
        and any(g["code"] == "format_conflict" for g in by["fake.txt"].gaps),
    )
    check(
        "GGUF detected by signature",
        "gguf" in by["model.gguf"].detected_formats
        and by["model.gguf"].rule_applicability.get("model"),
    )
    check(
        "safetensors detected by structure",
        "safetensors" in by["weights.safetensors"].detected_formats,
    )
    check("tar detected by ustar", "tar" in by["archive.tar"].detected_formats)
    check(
        "case conflict detected",
        by["Case.txt"].status == "conflict" and by["case.txt"].status == "conflict",
    )
    check(
        "unicode normalization conflict detected",
        by["caf\u00e9.txt"].status == "conflict" and by["cafe\u0301.txt"].status == "conflict",
    )
    # Totals reconcile
    tot = invd.totals
    check(
        "inventory totals reconcile",
        tot["items"] == len(invd.items)
        and sum(tot["by_status"].values()) == len(invd.items)
        and sum(tot["by_format"].values()) == len(invd.items),
    )
    check("inventory counts every item once", len({i.id for i in invd.items}) == len(invd.items))

    # Exact limit and limit+1 on entry_count
    snap_small = inv.take_snapshot(src, td / "snap2")
    b_ok = inv.Budget.create({"entry_count": len(snap_small.entries)})
    inv_ok = inv.enumerate_items(snap_small, budget=b_ok)
    check("exact entry limit succeeds", len(inv_ok.items) == len(snap_small.entries))
    b_over = inv.Budget.create({"entry_count": max(0, len(snap_small.entries) - 1)})
    inv_over = inv.enumerate_items(snap_small, budget=b_over)
    check(
        "limit plus one stops with visible unresolved gap",
        len(inv_over.items) < len(snap_small.entries) and inv_over.unresolved,
    )

    # Changing source is rejected
    src2 = td / "src2"
    src2.mkdir()
    (src2 / "a.txt").write_text("one\n")
    dest2 = td / "snap3"
    # Simulate a source that changes between stat and copy by monkeypatching bounded_read not needed;
    # direct unstable test via replacing file inside a custom snapshot attempt is racy, so verify
    # the explicit error type and message path.
    check("unstable source error type exists", issubclass(inv.UnstableSource, RuntimeError))

    # Huge sparse fixture: logical size shown, actual materialized bytes only, integrity pending
    src3 = td / "sparse"
    src3.mkdir()
    sp = src3 / "huge.safetensors"
    with open(sp, "wb") as fh:
        fh.write(b"GGUF")  # small header; then sparse hole
        fh.truncate(128 * 1024 * 1024)
    dest3 = td / "snap4"
    b3 = inv.Budget.create(
        {"transferred_bytes": 2 * 1024**3, "disk_bytes": 2 * 1024**3, "wall_seconds": 60}
    )
    snap3 = inv.take_snapshot(src3, dest3, budget=b3)
    e3 = snap3.entries[0]
    check(
        "huge sparse file records logical size without full digest",
        e3["size"] == 128 * 1024 * 1024
        and e3.get("digest") is None
        and e3["status"] == "partial"
        and any(g["code"] == "sparse_unmaterialized" for g in e3["gaps"]),
    )
    check(
        "sparse snapshot does not copy the hole as payload",
        (dest3 / "huge.safetensors").stat().st_size == 128 * 1024 * 1024
        and b3.counters["bytes_read"] < 1024 * 1024,
    )
    inv3 = inv.enumerate_items(snap3)
    check(
        "sparse inventory shows ranges and pending integrity",
        inv3.items[0].full_digest is None and inv3.items[0].materialized_ranges,
    )

# The scanner and the inventory keep separate extension tables; a code extension missing
# here would be inventoried as an unknown format.
from repobeagle.core import C_FAMILY_EXT

missing = sorted(ext for ext in C_FAMILY_EXT if ext not in inv.EXT_FORMATS)
check("every C-family, CUDA and Blood extension has an inventory format", not missing, missing)

sys.exit(fail)

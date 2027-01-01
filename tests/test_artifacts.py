#!/usr/bin/env python3
"""T16: universal artifact inspection, recursive extraction, conflicts, budgets, natives."""

import base64
import hashlib
import io
import json
import struct
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import repobeagle.artifacts as art
from repobeagle.budgets import Budget

fail = 0


def check(name, ok, detail=""):
    global fail
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        fail = 1


def make_zip(path, members, encrypt=None):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    if encrypt:
        raw = bytearray(Path(path).read_bytes())
        i = raw.find(b"PK\x01\x02")
        raw[i + 8] |= 0x1
        Path(path).write_bytes(bytes(raw))
    return path


def make_tar_gz(path, members):
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            if isinstance(data, bytes):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            else:
                tf.addfile(data)
    return path


with tempfile.TemporaryDirectory() as td:
    td = Path(td)

    # Nested multi-format extraction into private staging; no writes outside dest
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("note.txt", "hello\n")
    outer = make_zip(td / "outer.zip", {"inner.zip": inner.getvalue(), "top.txt": "top\n"})
    dest = td / "private" / "out"
    res = art.extract_archive(outer, dest)
    check(
        "nested archive extracted recursively",
        res["nested"] and res["nested"][0]["extracted"] == 1,
        res.get("nested"),
    )
    check(
        "nested evidence path preserved",
        any(m.get("path") == "inner.zip!/note.txt" for m in res["nested"][0]["members"]),
        res["nested"][0]["members"],
    )
    check(
        "extraction stays inside private root",
        (dest / "top.txt").exists() and (dest / "inner.zip.extracted" / "note.txt").exists(),
    )
    check("private extraction root mode 0700", oct(dest.stat().st_mode & 0o777) == "0o700")
    check("no file written beside dest", not (td / "top.txt").exists())

    # Exact limit and limit+1 on entry count
    z3 = make_zip(td / "three.zip", {"a.txt": "a", "b.txt": "b", "c.txt": "c"})
    b_exact = Budget.create({"entry_count": 3})
    r_exact = art.extract_archive(z3, td / "exact", budget=b_exact)
    check("exact entry limit extracts all", r_exact["extracted"] == 3 and not r_exact["truncated"])
    b_over = Budget.create({"entry_count": 2})
    r_over = art.extract_archive(z3, td / "over", budget=b_over)
    check(
        "limit plus one leaves visible unmaterialized members",
        r_over["extracted"] == 2 and r_over["truncated"] and r_over["unmaterialized"],
        r_over,
    )

    # Normalized-name conflicts and duplicate names
    zc = make_zip(
        td / "conflict.zip", {"File.txt": "one", "file.txt": "two", "sub": "f", "sub/x.txt": "x"}
    )
    rc = art.extract_archive(zc, td / "conflict-out")
    codes = {g["code"] for g in rc["gaps"]}
    check("case collision detected", "normalized_name_collision" in codes, codes)
    check("file/directory conflict detected", "file_directory_conflict" in codes, codes)
    check("conflicting member not counted as extracted", rc["extracted"] < rc["entries"])

    # Encrypted archive not inspected
    ze = make_zip(td / "enc.zip", {"a.txt": "ok"}, encrypt=True)
    re_ = art.extract_archive(ze, td / "enc-out")
    check(
        "encrypted archive enumerates but extracts nothing",
        re_["encrypted"] is True and re_["extracted"] == 0 and re_["entries"] == 1,
    )

    # Unsupported compression
    seven = td / "x.7z"
    seven.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\0" * 32)
    ru = art.extract_archive(seven, td / "7z-out")
    check(
        "unsupported compression yields gap and unmaterialized", ru["gaps"] and ru["unmaterialized"]
    )

    # Native formats
    elf = bytearray(64)
    elf[:4] = b"\x7fELF"
    elf[4] = 2
    elf[5] = 1
    struct.pack_into("<HHIQQQIHHHHHH", elf, 16, 2, 62, 1, 0x401000, 0, 0, 0, 64, 56, 0, 64, 0, 0)
    elf_p = td / "tool.bin"
    elf_p.write_bytes(bytes(elf))
    rn = art.inspect_native(elf_p)
    check(
        "ELF header/arch/type/entry inspected",
        rn["format"] == "elf"
        and rn["arch"] == "x86_64"
        and rn["bits"] == 64
        and rn["type"] == "executable"
        and rn["entry"] == 0x401000,
        rn,
    )

    # PE minimal
    pe = bytearray(64 + 24 + 240)
    pe[:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 64)
    pe[64:68] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 68, 0x8664, 0, 0, 0, 0, 240, 0x2002)
    struct.pack_into("<H", pe, 64 + 24, 0x20B)
    struct.pack_into("<I", pe, 64 + 24 + 16, 0x1000)
    struct.pack_into("<I", pe, 64 + 24 + 108, 16)
    pe_p = td / "app.exe"
    pe_p.write_bytes(bytes(pe))
    rp = art.inspect_native(pe_p)
    check(
        "PE header/arch/dll type inspected",
        rp["format"] == "pe" and rp["arch"] == "x86_64" and rp["type"] == "dll",
        rp,
    )

    # Mach-O minimal
    macho = bytearray(32)
    macho[:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<IIIIIII", macho, 4, 0x0100000C, 0, 2, 0, 0, 0, 0)
    m_p = td / "mac.bin"
    m_p.write_bytes(bytes(macho))
    rm = art.inspect_native(m_p)
    check(
        "Mach-O header/arch inspected",
        rm["format"] == "macho" and rm["arch"] == "arm64" and rm["type"] == "executable",
        rm,
    )

    # WASM with import and export sections
    def leb(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)

    wasm = bytearray(b"\x00asm" + struct.pack("<I", 1))
    imp_body = leb(1) + leb(3) + b"env" + leb(3) + b"log" + bytes([0]) + leb(0)
    wasm += bytes([2]) + leb(len(imp_body)) + imp_body
    exp_body = leb(1) + leb(3) + b"run" + bytes([0]) + leb(0)
    wasm += bytes([7]) + leb(len(exp_body)) + exp_body
    w_p = td / "mod.wasm"
    w_p.write_bytes(bytes(wasm))
    rw = art.inspect_native(w_p)
    check(
        "WASM imports/exports inspected",
        rw["format"] == "wasm"
        and "env.log" in rw["imports"]
        and any(e["name"] == "run" for e in rw["exports"]),
        rw,
    )

    # Opaque native component
    opaque = td / "opaque.bin"
    opaque.write_bytes(b"\x01\x02\x03\x04" * 8)
    check("opaque native component yields explicit gap", not art.inspect_native(opaque)["ok"])

    # JAR manifest, class inventory, entry points, unsupported bytecode
    class_bytes = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 61) + b"\x00" * 8
    jar = make_zip(
        td / "app.jar",
        {
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: com.example.Main\nClass-Path: lib/dep.jar\n",
            "com/example/Main.class": class_bytes,
        },
    )
    rj = art.inspect_jar(jar)
    check(
        "JAR manifest and entry point inspected",
        rj["ok"]
        and rj["entry_points"].get("Main-Class") == "com.example.Main"
        and rj["classes"] == ["com/example/Main.class"]
        and rj["dependencies"] == ["lib/dep.jar"],
        rj,
    )
    old_class = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 70) + b"\x00" * 8
    jar2 = make_zip(
        td / "old.jar", {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "A.class": old_class}
    )
    check(
        "unsupported JAR bytecode flagged",
        any(g["code"] == "unsupported_bytecode" for g in art.inspect_jar(jar2)["gaps"]),
    )

    # Wheel metadata/entry points/RECORD verification
    payload = b"print('hi')\n"
    digest = base64.urlsafe_b64encode(hashlib.sha256(payload).digest()).rstrip(b"=").decode()
    whl = make_zip(
        td / "pkg-1.0-py3-none-any.whl",
        {
            "pkg/__init__.py": payload,
            "pkg-1.0.dist-info/METADATA": "Name: pkg\nVersion: 1.0\nRequires-Dist: requests>=2\n",
            "pkg-1.0.dist-info/entry_points.txt": "[console_scripts]\npkg = pkg:main\n",
            "pkg-1.0.dist-info/RECORD": f"pkg/__init__.py,sha256={digest},{len(payload)}\npkg-1.0.dist-info/METADATA,,\n",
        },
    )
    rwh = art.inspect_wheel(whl)
    check(
        "wheel metadata/entry points/RECORD inspected",
        rwh["ok"]
        and rwh["metadata"].get("Name") == "pkg"
        and rwh["entry_points"]["console_scripts"]["pkg"] == "pkg:main"
        and rwh["requires"] == ["requests>=2"],
        rwh,
    )
    bad_whl = make_zip(
        td / "bad-1.0-py3-none-any.whl",
        {
            "pkg/__init__.py": b"tampered",
            "bad-1.0.dist-info/METADATA": "Name: bad\n",
            "bad-1.0.dist-info/RECORD": f"pkg/__init__.py,sha256={digest},10\n",
        },
    )
    check(
        "wheel RECORD mismatch detected",
        any(g["code"] == "wheel_record_mismatch" for g in art.inspect_wheel(bad_whl)["gaps"]),
    )

    # npm tarball lifecycle hooks and bins
    npm = make_tar_gz(
        td / "pkg.tgz",
        {
            "package/package.json": json.dumps(
                {
                    "name": "evil",
                    "version": "1.0.0",
                    "scripts": {"postinstall": "node x.js", "test": "echo"},
                    "bin": {"evil": "bin/evil.js"},
                    "dependencies": {"left-pad": "^1"},
                }
            ).encode()
        },
    )
    rn2 = art.inspect_npm_tarball(npm)
    check(
        "npm tarball hooks/bins/package reconciled",
        rn2["ok"]
        and rn2["lifecycle_hooks"] == ["postinstall"]
        and rn2["bins"] == {"evil": "bin/evil.js"}
        and rn2["package"]["name"] == "evil",
        rn2,
    )

    # crate build script / proc macro
    crate = make_tar_gz(
        td / "crate.crate",
        {
            "crate-1.0/Cargo.toml": b'[package]\nname = "crate"\nversion = "1.0.0"\nedition = "2021"\nbuild = "build.rs"\n[lib]\nproc-macro = true\n',
            "crate-1.0/build.rs": b"fn main() {}\n",
        },
    )
    rcr = art.inspect_crate(crate)
    check(
        "crate build script and proc macro detected",
        rcr["ok"] and rcr["build_script"] and rcr["proc_macro"],
        rcr,
    )

    # Submodules: absent and pinned local synthetic; no recursive fetching without policy
    repo = td / "repo"
    (repo / "sub-present").mkdir(parents=True)
    (repo / "sub-present" / "file.txt").write_text("x")
    (repo / ".gitmodules").write_text(
        '[submodule "a"]\n\tpath = sub-absent\n\turl = https://example.test/a.git\n'
        '[submodule "b"]\n\tpath = sub-present\n\turl = https://example.test/b.git\n'
    )
    unapproved = art.inspect_gitmodules(repo)
    check(
        "absent submodule recorded unmaterialized",
        any(s["status"] == "absent" for s in unapproved["submodules"])
        and unapproved["fetched"] == 0,
    )
    check(
        "no recursive fetching without policy",
        any("not approved" in u["reason"] for u in unapproved["unmaterialized"]),
    )
    approved = art.inspect_gitmodules(repo, approved_origins={"example.test"})
    check(
        "approved local submodule inspected without fetch",
        any(s["path"] == "sub-present" and s["status"] == "local" for s in approved["submodules"])
        and approved["fetched"] == 1,
    )

    # LFS pointers preserved unmaterialized
    lfsroot = td / "lfs"
    lfsroot.mkdir()
    (lfsroot / "weights.bin").write_text(
        "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 123\n"
    )
    ptrs = art.inspect_lfs_pointers(lfsroot)
    check(
        "LFS pointer preserved unmaterialized",
        len(ptrs) == 1 and ptrs[0]["unmaterialized"] and ptrs[0]["size"] == 123,
    )

    # Polyglot / extension mismatch through classifier
    from repobeagle.inventory import classify_path

    cls = classify_path("logo.png", b"\x7fELF" + b"\x00" * 32)
    check(
        "polyglot/extension mismatch is visible",
        cls["status"] == "ambiguous" and any(g["code"] == "format_conflict" for g in cls["gaps"]),
    )

    # Artifact dispatcher on a jar
    ra = art.inspect_artifact(jar)
    check("artifact registry dispatches JAR adapter", ra.get("format") == "jar" and ra.get("ok"))

    # Wheel RECORD: CSV quoting, non-sha256 digests, completeness fields
    payload = b"print('x')\n"
    d384 = base64.urlsafe_b64encode(hashlib.sha384(payload).digest()).rstrip(b"=").decode()
    quoted = make_zip(
        td / "quoted-1.0-py3-none-any.whl",
        {
            "pkg/a,b.py": payload,
            "pkg/unlisted.py": b"x = 1\n",
            "quoted-1.0.dist-info/METADATA": "Name: quoted\nVersion: 1.0\n",
            "quoted-1.0.dist-info/RECORD": f'"pkg/a,b.py",sha384={d384},{len(payload)}\n',
        },
    )
    rq = art.inspect_wheel(quoted)
    check(
        "wheel RECORD handles quoted commas and sha384",
        rq["ok"] and not rq["record_mismatches"] and "pkg/unlisted.py" in rq["record_unlisted"],
        rq,
    )

    # npm manifest: string bin, nested manifest ignored, duplicates and oversize reported
    nested = make_tar_gz(
        td / "nested.tgz",
        {
            "package/package.json": json.dumps(
                {
                    "name": "ok",
                    "version": "1.0.0",
                    "bin": "cli.js",
                    "scripts": {"postinstall": "node x.js"},
                }
            ).encode(),
            "package/nested/package.json": json.dumps(
                {"name": "nested", "scripts": {"postinstall": "node y.js"}}
            ).encode(),
        },
    )
    rn = art.inspect_npm_tarball(nested)
    check(
        "npm string bin normalized and nested manifest ignored",
        rn["ok"] and rn["bins"] == {"ok": "cli.js"} and rn["lifecycle_hooks"] == ["postinstall"],
        rn,
    )
    dup = make_tar_gz(
        td / "dup.tgz",
        {
            "package/package.json": json.dumps({"name": "a", "version": "1.0.0"}).encode(),
            "package.json": json.dumps({"name": "b", "version": "2.0.0"}).encode(),
        },
    )
    rd = art.inspect_npm_tarball(dup)
    check(
        "duplicate root manifests are reported",
        any(g["code"] == "package_json_duplicate" for g in rd["gaps"]),
        rd,
    )
    oversized = make_tar_gz(
        td / "oversized.tgz",
        {"package/package.json": b"{" + b" " * 2_000_001 + b"}"},
    )
    ro = art.inspect_npm_tarball(oversized)
    check(
        "oversized package.json is reported",
        any(g["code"] == "package_json_oversized" for g in ro["gaps"]),
        ro,
    )

sys.exit(fail)

"""Offline release checks for T24/T25, Git and local watch."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle import receipts as rc
from repobeagle.git_content import verify_archive
from repobeagle.local_watch import LocalWatch


class Assurance(unittest.TestCase):
    def test_rfc8032_section_7_1_second_vector(self):
        seed = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        pub = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertEqual(rc.ed25519_public_key(seed), pub)
        self.assertEqual(rc.ed25519_sign(seed, b"r"), sig)
        self.assertTrue(rc.ed25519_verify(pub, b"r", sig))
        self.assertFalse(rc.ed25519_verify(pub, b"r", sig[:32] + rc._L.to_bytes(32, "little")))
        for y in (0, 1, rc._P - 1, rc._P, (1 << 255) + 1):
            key = y.to_bytes(32, "little")
            self.assertFalse(rc.ed25519_verify(key, b"", key + bytes(32)))
            self.assertFalse(rc.ed25519_verify(pub, b"r", key + sig[32:]))

    def test_differential(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("cryptography unavailable")
        for size in (0, 64, 1025):
            seed = bytes([size % 255]) * 32
            msg = bytes(size)
            key = Ed25519PrivateKey.from_private_bytes(seed)
            pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            sig = key.sign(msg)
            self.assertEqual(rc.ed25519_sign(seed, msg), sig)
            self.assertTrue(rc.ed25519_verify(pub, msg, sig))
            self.assertFalse(rc.ed25519_verify(pub, msg + b"!", sig))

    def test_json(self):
        for obj in ({1: 1}, {"\ud800": 0}, {"x": "\udfff"}, 2**53, float("nan")):
            with self.assertRaises(rc.CanonicalizationError):
                rc.canonical_json_bytes(obj)
        self.assertEqual(
            rc.canonical_json_bytes({"\ue000": 0, "😀": 1}), '{"😀":1,"\ue000":0}'.encode()
        )

    def test_archive(self):
        commit, tree = "a" * 40, "b" * 40
        entry = dict(
            path="file",
            mode="100644",
            type="blob",
            size=1,
            sha=hashlib.sha1(b"blob 1\0x").hexdigest(),
        )

        class API:
            def fetch_json(self, url):
                if url.endswith("/commits/" + commit):
                    return {"sha": commit, "tree": {"sha": tree}}
                assert url.endswith("/trees/" + tree + "?recursive=1")
                return {"sha": tree, "truncated": False, "tree": [entry]}

        for files in ([b"x"], [b"y"], [], [b"x", b"x"]):
            with tempfile.NamedTemporaryFile() as tmp:
                with tarfile.open(tmp.name, "w:gz") as archive:
                    prefix = "repo-" + commit
                    root = tarfile.TarInfo(prefix)
                    root.type = tarfile.DIRTYPE
                    archive.addfile(root)
                    for data in files:
                        f = tarfile.TarInfo(prefix + "/file")
                        f.size = len(data)
                        archive.addfile(f, io.BytesIO(data))
                if files == [b"x"]:
                    self.assertEqual(verify_archive(tmp.name, "owner/repo", commit, API()), tree)
                else:
                    with self.assertRaises((ValueError, KeyError)):
                        verify_archive(tmp.name, "owner/repo", commit, API())

    def test_notification(self):
        received = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(204)
                self.end_headers()

        with (
            HTTPServer(("127.0.0.1", 0), Receiver) as server,
            patch.dict(os.environ, {"no_proxy": "*"}),
        ):
            server.timeout = 3
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            watch = LocalWatch(None, destination="https://notify.invalid/test")
            # Substitute only the test transport destination after authorization.
            watch.sender = lambda _, payload: watch._default_send(
                f"http://127.0.0.1:{server.server_port}/", payload
            )
            result = {"alerts": [{"id": "fixture"}], "alerts_created": 1}
            self.assertFalse(watch._deliver(result)["sent"])
            watch.notification_config = {"authorized": True, "notifications_enabled": True}
            self.assertTrue(watch._deliver(result)["sent"])
            thread.join()
            self.assertEqual(received[0]["alerts"], result["alerts"])

    def test_cli_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "input"
            src.mkdir()
            (src / "a.py").write_text("x=1")
            out = Path(tmp) / "scan.json"
            for i in range(3):
                (src / "b.py").write_text(f"y={i}")
                args = ["--no-cache"] if i == 2 else []
                subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "repobeagle.py"),
                        "scan",
                        str(src),
                        "--fast",
                        "--no-docker",
                        "--json",
                        str(out),
                        *args,
                    ],
                    env={**os.environ, "XDG_CACHE_HOME": tmp},
                    check=True,
                    capture_output=True,
                )
                doc = json.loads(out.read_bytes())
                tools = doc.get("tools") or doc["meta"]["tools"]
                stats = tools["agent-checks"].get("fact_cache")
                self.assertEqual(stats, None if args else {"hits": i, "misses": 2 - i})


if __name__ == "__main__":
    unittest.main()

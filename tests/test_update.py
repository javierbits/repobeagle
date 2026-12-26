"""Regression tests for the installed updater. Never pull an image or change a real checkout."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from repobeagle import cli


class Update(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / ".git").mkdir()
        (self.root / "VERSION").write_text("v1.206.0")
        (self.root / "install.sh").write_text(
            'printf "%s" "${BEAGLE_IMAGE-unset}" > "$BEAGLE_BIN/installed"\n'
        )
        self.image = "ghcr.io/javierbits/repobeagle:v1.205.1"
        (self.root / "repobeagle").write_text(
            f'export BEAGLE_IMAGE="${{BEAGLE_IMAGE:-{self.image}}}"\nexec python3 "{self.root}/repobeagle.py" "$@"\n'
        )
        for ctx in (
            patch.object(cli, "__file__", str(self.root / "repobeagle" / "cli.py")),
            patch.object(cli, "VERSION", "1.205.1"),
            patch.object(cli, "RELEASE", "v1.205.1"),
            patch.object(cli, "IMAGE", self.image),
            patch.dict(os.environ, BEAGLE_BIN=temp.name, BEAGLE_IMAGE=self.image),
            patch.object(cli, "_pull_image", return_value=True),
            patch.object(cli, "docker_available", return_value=True),
            patch.object(cli, "_cleanup_old_images"),
        ):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.output = io.StringIO()

    def update(self, latest="v1.206.0", git_rc=0, check=False):
        real_call = subprocess.call

        def call(cmd, **kwargs):
            if cmd[0] == "git":
                return git_rc
            return real_call(cmd, **kwargs)

        with (
            patch.object(cli, "latest_release", return_value=latest),
            patch.object(cli.subprocess, "call", side_effect=call),
            redirect_stdout(self.output),
            redirect_stderr(self.output),
        ):
            return cli.cmd_update(SimpleNamespace(check=check))

    def test_inherited_wrapper_pin(self):
        self.assertEqual(self.update(), 0)
        self.assertEqual((self.root / "installed").read_text(), "unset")
        self.assertEqual(os.environ["BEAGLE_IMAGE"], self.image)
        cli._cleanup_old_images.assert_called_once_with(
            {"ghcr.io/javierbits/repobeagle:v1.206.0"}, "v1.206.0"
        )

    def test_api_unavailable(self):
        self.assertEqual(self.update(""), 0)
        self.assertEqual((self.root / "installed").read_text(), "unset")
        self.assertNotIn("up to date", self.output.getvalue())

    def test_git_failure(self):
        self.assertNotEqual(self.update(git_rc=1), 0)
        self.assertFalse((self.root / "installed").exists())

    def test_check_unknown(self):
        self.assertNotEqual(self.update("", check=True), 0)
        self.assertFalse((self.root / "installed").exists())

    def test_install_failure(self):
        (self.root / "install.sh").write_text("exit 7")
        self.assertEqual(self.update(), 7)
        cli._pull_image.assert_not_called()
        cli._cleanup_old_images.assert_not_called()

    def test_custom_override(self):
        os.environ["BEAGLE_IMAGE"] = "registry.example.org/custom:v2"
        self.assertEqual(self.update(), 0)
        self.assertEqual((self.root / "installed").read_text(), os.environ["BEAGLE_IMAGE"])

    def test_explicit_version_pin(self):
        pin = "ghcr.io/javierbits/repobeagle:v1.204.0"
        os.environ["BEAGLE_IMAGE"] = pin
        self.assertEqual(self.update(), 0)
        self.assertEqual((self.root / "installed").read_text(), pin)
        cli._cleanup_old_images.assert_not_called()

    def test_stale_wrapper_repair(self):
        with patch.object(cli, "RELEASE", "v1.206.0"), patch.object(cli, "VERSION", "1.206.0"):
            self.assertEqual(self.update(), 0)
        self.assertEqual((self.root / "installed").read_text(), "unset")

    def test_bad_checkout_never_retargets(self):
        for version in ("", "v2.9.0"):
            (self.root / "VERSION").write_text(version)
            self.assertEqual(self.update("v2.10.0"), 1)
            self.assertFalse((self.root / "installed").exists())
        cli._pull_image.assert_not_called()
        cli._cleanup_old_images.assert_not_called()

    def test_version_check(self):
        self.assertEqual(self.update("v1.206.0", check=True), 10)
        self.assertEqual(self.update("v1.205.1", check=True), 0)
        cli._pull_image.assert_not_called()
        cli._cleanup_old_images.assert_not_called()

    def test_image_refresh_failure(self):
        (self.root / "VERSION").write_text("v1.205.1")
        with (
            patch.object(cli, "docker_available", return_value=True),
            patch.object(cli, "_pull_image", return_value=False),
        ):
            self.assertEqual(self.update("v1.205.1"), 1)
        self.assertNotIn("up to date", self.output.getvalue())

    def test_standalone_install_refreshes_from_upstream_installer(self):
        (self.root / ".git").rmdir()
        (self.root / ".repobeagle-tarball").write_text("")
        stub = (
            b'#!/usr/bin/env bash\nprintf "%s" "${BEAGLE_IMAGE-unset}" > "$BEAGLE_BIN/installed"\n'
        )
        with patch.object(cli, "_web_get", return_value=(stub, "install.sh")):
            self.assertEqual(self.update(), 0)
        self.assertEqual((self.root / "installed").read_text(), "unset")
        cli._cleanup_old_images.assert_called_once_with(
            {"ghcr.io/javierbits/repobeagle:v1.206.0"}, "v1.206.0"
        )

    def test_standalone_install_falls_back_to_local_installer(self):
        (self.root / ".git").rmdir()
        (self.root / ".repobeagle-tarball").write_text("")
        with patch.object(cli, "_web_get", side_effect=OSError("offline")):
            self.assertEqual(self.update(), 0)
        self.assertEqual((self.root / "installed").read_text(), "unset")

    def test_real_installer_migrates_generated_wrapper(self):
        # Exercise the actual shell installer with local inert replacements for all network tools.
        script = self.root / "install.sh"
        script.write_bytes((ROOT / "install.sh").read_bytes())
        for tool in ("docker", "cosign", "osv-scanner", "curl"):
            f = self.root / tool
            f.write_text("#!/bin/sh\nexit " + ("1" if tool == "curl" else "0") + "\n")
            f.chmod(0o755)
        wrapper = self.root / "repobeagle"
        env = dict(
            os.environ,
            PATH=str(self.root) + os.pathsep + os.defpath,
            BEAGLE_HOME=str(self.root / "home"),
        )
        for old in (self.image, self.image.replace("javierbits", "jvr0x")):
            wrapper.write_text(
                f'#!/usr/bin/env bash\nexport BEAGLE_IMAGE="${{BEAGLE_IMAGE:-{old}}}"\nexec python3 "{self.root}/repobeagle.py" "$@"\n'
            )
            for configured, expected in (
                (old, "ghcr.io/javierbits/repobeagle:v1.206.0"),
                ("example.org/custom:v5", "example.org/custom:v5"),
                (
                    "ghcr.io/javierbits/repobeagle:v1.204.0",
                    "ghcr.io/javierbits/repobeagle:v1.204.0",
                ),
            ):
                subprocess.run(
                    ["bash", str(script)],
                    env=dict(env, BEAGLE_IMAGE=configured),
                    check=True,
                    capture_output=True,
                    timeout=10,
                )
                self.assertIn(expected, wrapper.read_text())

    def test_doctor(self):
        for ready, expected in ((True, 0), (False, 1)):
            with (
                patch.object(cli, "docker_available", return_value=True),
                patch.object(cli, "docker_ok", return_value=ready),
                patch.object(cli, "latest_release", side_effect=AssertionError),
                patch.object(cli.shutil, "which", return_value=None if not ready else "/host/tool"),
                redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(cli.cmd_doctor(SimpleNamespace(json=True)), expected)
                data = json.loads(out.getvalue())
                self.assertEqual(data["image_available"], ready)
                self.assertEqual(bool(data["issues"]), not ready)
        with (
            patch.object(cli, "IMAGE", "ghcr.io/javierbits/repobeagle:v1.0.0"),
            patch.object(cli, "docker_available", return_value=False),
            redirect_stdout(io.StringIO()) as out,
        ):
            self.assertEqual(cli.cmd_doctor(SimpleNamespace(json=False)), 1)
            self.assertIn("./install.sh", out.getvalue())


if __name__ == "__main__":
    unittest.main()

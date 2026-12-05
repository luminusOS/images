import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import controls
from test_dockerfile_verify import fixture


class DockerfileControlsTest(unittest.TestCase):
    def test_controls_check_config_and_swap(self):
        expected = hashlib.sha256(b"original").hexdigest()

        def execute(args, **kwargs):
            self.assertEqual(args[args.index("-scenario") + 1], "dockerfile")
            mode = args[args.index("-mode") + 1]
            path = Path(args[args.index("-output") + 1])
            if mode == "reject":
                return subprocess.CompletedProcess(
                    args, 1, "", "nonce measurement mismatch"
                )
            fixture(path, nonce=b"replacement" if mode == "swap" else b"original")
            return subprocess.CompletedProcess(
                args, 0, "", "measured sha256:" + expected
            )

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", side_effect=execute),
        ):
            controls.check("binary", "unix:///test", directory, scenario="dockerfile")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_swap_wrong_config_is_not_nonce_success(self):
        expected = hashlib.sha256(b"original").hexdigest()

        def execute(args, **kwargs):
            mode = args[args.index("-mode") + 1]
            path = Path(args[args.index("-output") + 1])
            fixture(
                path,
                nonce=b"replacement" if mode == "swap" else b"original",
                config={} if mode == "swap" else None,
            )
            return subprocess.CompletedProcess(
                args, 0, "", "measured sha256:" + expected
            )

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", side_effect=execute),
            self.assertRaisesRegex(ValueError, "another reason"),
        ):
            controls.check("binary", "unix:///test", directory, scenario="dockerfile")

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import controls
from test_verify import fixture


class ControlsTest(unittest.TestCase):
    def test_full_controls(self):
        nonce = hashlib.sha256(b"original").hexdigest()

        def execute(args, **kwargs):
            mode = args[args.index("-mode") + 1]
            path = Path(args[args.index("-output") + 1])
            if mode == "reject":
                return subprocess.CompletedProcess(
                    args, 1, "", "build: nonce measurement mismatch"
                )
            fixture(path, nonce=b"replacement" if mode == "swap" else b"original")
            return subprocess.CompletedProcess(args, 0, "", "measured sha256:" + nonce)

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", side_effect=execute),
        ):
            controls.check("binary", "unix:///test", directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_connection_failure_is_not_a_negative_pass(self):
        result = subprocess.CompletedProcess([], 1, "", "connection failed")
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", return_value=result),
            self.assertRaisesRegex(ValueError, "accept"),
        ):
            controls.check("binary", "unix:///test", directory)

    def test_reject_wrong_error_is_not_a_pass(self):
        nonce = hashlib.sha256(b"original").hexdigest()

        def execute(args, **kwargs):
            mode = args[args.index("-mode") + 1]
            if mode == "reject":
                return subprocess.CompletedProcess(args, 1, "", "connection failed")
            fixture(
                Path(args[args.index("-output") + 1]),
                nonce=b"replacement" if mode == "swap" else b"original",
            )
            return subprocess.CompletedProcess(args, 0, "", "measured sha256:" + nonce)

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", side_effect=execute),
            self.assertRaisesRegex(ValueError, "reject"),
        ):
            controls.check("binary", "unix:///test", directory)

    def test_reject_artifact_is_not_a_pass(self):
        nonce = hashlib.sha256(b"original").hexdigest()

        def execute(args, **kwargs):
            mode = args[args.index("-mode") + 1]
            path = Path(args[args.index("-output") + 1])
            if mode == "reject":
                path.write_bytes(b"partial")
                return subprocess.CompletedProcess(
                    args, 1, "", "nonce measurement mismatch"
                )
            fixture(path, nonce=b"replacement" if mode == "swap" else b"original")
            return subprocess.CompletedProcess(args, 0, "", "measured sha256:" + nonce)

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", side_effect=execute),
            self.assertRaisesRegex(ValueError, "reject"),
        ):
            controls.check("binary", "unix:///test", directory)

    def test_swap_rejects_other_verifier_errors(self):
        nonce = hashlib.sha256(b"original").hexdigest()

        def execute(args, **kwargs):
            mode = args[args.index("-mode") + 1]
            path = Path(args[args.index("-output") + 1])
            fixture(path, corrupt_layer=(mode == "swap"))
            return subprocess.CompletedProcess(args, 0, "", "measured sha256:" + nonce)

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("controls.subprocess.run", side_effect=execute),
            self.assertRaisesRegex(ValueError, "another reason"),
        ):
            controls.check("binary", "unix:///test", directory)

    def test_swap_rejects_missing_or_multiple_nonces(self):
        nonce = hashlib.sha256(b"original").hexdigest()
        for count in (0, 2):
            with self.subTest(count=count):

                def execute(args, *, count=count, **kwargs):
                    mode = args[args.index("-mode") + 1]
                    path = Path(args[args.index("-output") + 1])
                    fixture(
                        path,
                        nonce=b"replacement" if mode == "swap" else b"original",
                        nonce_count=count if mode == "swap" else 1,
                    )
                    return subprocess.CompletedProcess(
                        args, 0, "", "measured sha256:" + nonce
                    )

                with (
                    tempfile.TemporaryDirectory() as directory,
                    mock.patch("controls.subprocess.run", side_effect=execute),
                    self.assertRaisesRegex(
                        ValueError, "another reason: expected exactly one nonce"
                    ),
                ):
                    controls.check("binary", "unix:///test", directory)


if __name__ == "__main__":
    unittest.main()

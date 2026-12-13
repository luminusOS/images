import fcntl
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".github/scripts/workflow"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location(
    "target_attestation_consumer", SCRIPTS / "target_attestation_consumer.py"
)
consumer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(consumer)

MANIFEST = "sha256:" + "b" * 64
SHA = "a" * 40
TARGET = json.dumps(
    {
        "architecture": "x86_64",
        "kernel": "6.1-1.x86_64",
        "kernel_devel_sha256": "c" * 64,
        "manifest": MANIFEST,
        "version": "45.abcdef012345",
    },
    sort_keys=True,
    separators=(",", ":"),
).encode()


def verified_result(raw=TARGET, run="31", attempt="2"):
    return json.dumps(
        [
            {
                "verificationResult": {
                    "signature": {
                        "certificate": {
                            "issuer": "https://token.actions.githubusercontent.com",
                            "sourceRepositoryIdentifier": "1118572971",
                            "runInvocationURI": f"https://github.com/luminusOS/images/actions/runs/{run}/attempts/{attempt}",
                            "buildSignerURI": "https://github.com/luminusOS/images/.github/workflows/nvidia-testing-target.yml@refs/heads/main",
                        }
                    },
                    "statement": {
                        "_type": "https://in-toto.io/Statement/v1",
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "subject": [
                            {
                                "name": "target.json",
                                "digest": {"sha256": hashlib.sha256(raw).hexdigest()},
                            }
                        ],
                    },
                }
            }
        ]
    ).encode()


class TargetConsumerTests(unittest.TestCase):
    def invoke(self, raw=TARGET, **kwargs):
        return consumer.verify_target(
            raw,
            b'{"synthetic":"bundle"}',
            expected_manifest=MANIFEST,
            target_run_id="31",
            target_run_attempt="2",
            workflow_sha=SHA,
            **kwargs,
        )

    def test_verifies_snapshot_with_pinned_target_identity(self):
        bundle_paths = []

        def mock_gh(command, **options):
            self.assertEqual(command[:3], ["gh", "attestation", "verify"])
            self.assertEqual(Path(command[3]).read_bytes(), TARGET)
            path = Path(command[command.index("--bundle") + 1])
            bundle_paths.append(path)
            self.assertEqual(path.name, "bundle.json")
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.read_bytes(), b'{"synthetic":"bundle"}')
            fd = int(command[3].rsplit("/", 1)[1])
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
            self.assertEqual(os.read(fd, len(TARGET)), TARGET)
            for flag, value in (
                ("--repo", "luminusOS/images"),
                (
                    "--signer-workflow",
                    "luminusOS/images/.github/workflows/nvidia-testing-target.yml",
                ),
                ("--signer-digest", SHA),
                ("--source-digest", SHA),
                ("--source-ref", "refs/heads/main"),
            ):
                self.assertEqual(command[command.index(flag) + 1], value)
            self.assertIn("--deny-self-hosted-runners", command)
            options["stdout"].write(verified_result())

        with patch.object(consumer.subprocess, "run", side_effect=mock_gh):
            self.assertEqual(self.invoke()["manifest"], MANIFEST)
        self.assertFalse(bundle_paths[0].parent.exists())

    def test_bundle_removed_when_gh_fails(self):
        bundle_paths = []

        def mock_gh(command, **_options):
            bundle_paths.append(Path(command[command.index("--bundle") + 1]))
            raise subprocess.CalledProcessError(1, "gh")

        with (
            patch.object(consumer.subprocess, "run", side_effect=mock_gh),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.invoke()
        self.assertFalse(bundle_paths[0].parent.exists())

    def test_snapshot_and_bundle_visible_to_local_child(self):
        real_run = subprocess.run

        def local_verifier(command, **options):
            program = (
                "import os,sys; "
                "assert os.read(int(sys.argv[1]), 16384) == bytes.fromhex(sys.argv[3]); "
                "assert open(sys.argv[2], 'rb').read() == b'{\"synthetic\":\"bundle\"}'; "
                "sys.stdout.buffer.write(bytes.fromhex(sys.argv[4]))"
            )
            return real_run(
                [
                    sys.executable,
                    "-c",
                    program,
                    command[3].rsplit("/", 1)[1],
                    command[command.index("--bundle") + 1],
                    TARGET.hex(),
                    verified_result().hex(),
                ],
                **options,
            )

        with patch.object(consumer.subprocess, "run", side_effect=local_verifier):
            self.assertEqual(self.invoke()["manifest"], MANIFEST)

    def test_rejects_wrong_certificate_or_subject_and_failed_verifier(self):
        for result in (
            verified_result(run="32"),
            verified_result(attempt="3"),
            verified_result(raw=b"other"),
            b"[]",
        ):

            def mock_gh(_command, *, response=result, **options):
                options["stdout"].write(response)

            with (
                self.subTest(result=result),
                patch.object(consumer.subprocess, "run", side_effect=mock_gh),
                self.assertRaises(ValueError),
            ):
                self.invoke()
        with (
            patch.object(
                consumer.subprocess,
                "run",
                side_effect=subprocess.CalledProcessError(1, "gh"),
            ),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.invoke()

    def test_snapshot_is_sealed_and_rejects_manifest_mismatch(self):
        def mock_gh(command, **options):
            fd = int(command[3].rsplit("/", 1)[1])
            self.assertIn(fd, options["pass_fds"])
            self.assertEqual(
                fcntl.fcntl(fd, consumer.hardware_relay_archive.F_GET_SEALS)
                & consumer.hardware_relay_archive.SEALS,
                consumer.hardware_relay_archive.SEALS,
            )
            with self.assertRaises(OSError):
                os.pwrite(fd, b"changed", 0)
            with self.assertRaises(OSError):
                os.ftruncate(fd, len(TARGET) - 1)
            with self.assertRaises(OSError):
                os.ftruncate(fd, len(TARGET) + 1)
            options["stdout"].write(verified_result())

        with patch.object(consumer.subprocess, "run", side_effect=mock_gh):
            self.assertEqual(self.invoke()["manifest"], MANIFEST)
        with patch.object(consumer.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                self.invoke(
                    TARGET.replace(MANIFEST.encode(), ("sha256:" + "d" * 64).encode())
                )
            run.assert_not_called()

    def test_rejects_invalid_independent_identity(self):
        with patch.object(consumer.subprocess, "run") as run:
            for identity in (("0", "2", SHA), ("31", "02", SHA), ("31", "2", "x" * 40)):
                with self.subTest(identity=identity), self.assertRaises(ValueError):
                    consumer.verify_target(
                        TARGET,
                        b"{}",
                        expected_manifest=MANIFEST,
                        target_run_id=identity[0],
                        target_run_attempt=identity[1],
                        workflow_sha=identity[2],
                    )
            run.assert_not_called()

    def test_incomplete_seals_stop_before_verification(self):
        real_fcntl = fcntl.fcntl

        def incomplete(fd, command, *args):
            if command == consumer.hardware_relay_archive.F_GET_SEALS:
                return 0
            return real_fcntl(fd, command, *args)

        with (
            patch.object(fcntl, "fcntl", side_effect=incomplete),
            patch.object(consumer.subprocess, "run") as run,
        ):
            with self.assertRaisesRegex(ValueError, "failed to seal"):
                self.invoke()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()

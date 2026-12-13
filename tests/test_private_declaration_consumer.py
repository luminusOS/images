import importlib.util
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PATH = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/private_declaration_consumer.py"
)
sys.path.insert(0, str(PATH.parent))
spec = importlib.util.spec_from_file_location("private_declaration_consumer", PATH)
consumer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(consumer)

PRODUCER = {
    "repository": "example/hardware",
    "commit": "a" * 40,
    "workflow": ".github/workflows/build.yml",
    "run_id": 123,
    "attempt": 2,
}
TARGET = {
    "version": "45.123456789abc",
    "manifest": "sha256:" + "b" * 64,
    "architecture": "x86_64",
    "kernel": "6.1.x86_64",
    "kernel_devel_sha256": "c" * 64,
}
EXPECTED = {
    "repository_id": "12345",
    "producer": PRODUCER,
    "target": TARGET,
    "feature": "nvidia-open",
    "source_ref": "refs/heads/main",
    "workflow_uri": "https://github.com/example/hardware/.github/workflows/build.yml@refs/heads/main",
}


def package(declaration=None, members=None):
    archive = b"abc" + bytes(10237)
    import hashlib

    declaration = declaration or {
        "version": 1,
        "nonce": "d" * 64,
        "feature": "nvidia-open",
        "archive": {
            "sha256": hashlib.sha256(archive).hexdigest(),
            "size": len(archive),
        },
        "producer": PRODUCER,
        "target": TARGET,
    }
    entries = members or [
        ("declaration.json", json.dumps(declaration).encode()),
        ("bundle.json", b"{}"),
        ("candidate.tar", archive),
    ]
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            tar.addfile(info, io.BytesIO(data))
    return output.getvalue()


class ConsumerTests(unittest.TestCase):
    def test_real_size_limits_include_tar_overhead(self):
        self.assertEqual(
            consumer.PAYLOAD_LIMIT, consumer.hardware_relay_contract.MAX_ARCHIVE_BYTES
        )
        self.assertEqual(consumer.ENVELOPE_LIMIT % 10240, 0)
        self.assertGreaterEqual(
            consumer.ENVELOPE_LIMIT,
            consumer.PAYLOAD_LIMIT
            + consumer.DOCUMENT_LIMIT
            + consumer.BUNDLE_LIMIT
            + 3 * 512
            + 1024,
        )

    def test_snapshot_rejects_over_actual_envelope_limit_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sparse"
            with path.open("wb") as stream:
                stream.truncate(consumer.ENVELOPE_LIMIT)
            path.chmod(0o600)
            with mock.patch.object(consumer, "copy_exact") as copy:
                fd = consumer.snapshot(path)
                os.close(fd)
                copy.assert_called_once()
            for excess in (1, 10240):
                with self.subTest(excess=excess):
                    with path.open("r+b") as stream:
                        stream.truncate(consumer.ENVELOPE_LIMIT + excess)
                    with (
                        mock.patch.object(consumer, "copy_exact") as copy,
                        self.assertRaises(ValueError),
                    ):
                        consumer.snapshot(path)
                    copy.assert_not_called()

    def test_declaration_real_payload_limit_and_next_aligned_size(self):
        maximum = consumer.PAYLOAD_LIMIT // 10240 * 10240
        declaration = {
            "version": 1,
            "nonce": "d" * 64,
            "feature": EXPECTED["feature"],
            "archive": {"sha256": "a" * 64, "size": maximum},
            "producer": PRODUCER,
            "target": TARGET,
        }
        consumer.declaration(json.dumps(declaration).encode(), EXPECTED)
        declaration["archive"]["size"] = maximum + 10240
        with self.assertRaises(ValueError):
            consumer.declaration(json.dumps(declaration).encode(), EXPECTED)

    def test_separate_envelope_and_payload_boundaries(self):
        payload_limit = 10240
        envelope_limit = 20480
        valid = package()
        self.assertEqual(len(valid), envelope_limit)
        with (
            mock.patch.object(consumer, "PAYLOAD_LIMIT", payload_limit, create=True),
            mock.patch.object(consumer, "ENVELOPE_LIMIT", envelope_limit, create=True),
        ):
            self.assertEqual(self.run_consumer(valid)["feature"], "nvidia-open")
            with self.assertRaises(ValueError):
                self.run_consumer(valid + bytes(10240))
            oversized = package(
                members=[
                    ("declaration.json", b"{}"),
                    ("bundle.json", b"{}"),
                    ("candidate.tar", bytes(payload_limit + 1)),
                ]
            )
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "oversized"
                path.write_bytes(oversized)
                path.chmod(0o600)
                with mock.patch.object(
                    consumer, "ENVELOPE_LIMIT", len(oversized), create=True
                ):
                    fd = consumer.snapshot(path)
                try:
                    with self.assertRaisesRegex(ValueError, "invalid USTAR member"):
                        consumer.members(fd)
                finally:
                    os.close(fd)

    def test_declaration_payload_boundary(self):
        declaration = {
            "version": 1,
            "nonce": "d" * 64,
            "feature": EXPECTED["feature"],
            "archive": {"sha256": "a" * 64, "size": 10240},
            "producer": PRODUCER,
            "target": TARGET,
        }
        with mock.patch.object(consumer, "PAYLOAD_LIMIT", 10240, create=True):
            consumer.declaration(json.dumps(declaration).encode(), EXPECTED)
            declaration["archive"]["size"] = 20480
            with self.assertRaises(ValueError):
                consumer.declaration(json.dumps(declaration).encode(), EXPECTED)

    def run_consumer(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transport.tar"
            path.write_bytes(data)
            path.chmod(0o600)
            with (
                mock.patch.object(
                    consumer, "verify_with_gh", return_value=b"verified"
                ) as verify,
                mock.patch.object(
                    consumer.policy, "require_verified_attestation"
                ) as policy,
            ):
                result = consumer.consume(path, EXPECTED)
                self.assertTrue(verify.called)
                self.assertTrue(policy.called)
                os.close(result["archive_fd"])
                return result

    def test_accepts_well_formed_fixture_with_mocked_verifier(self):
        self.assertEqual(self.run_consumer(package())["feature"], "nvidia-open")

    def test_rejects_reordered_or_duplicate_members(self):
        for entries in (
            [
                ("bundle.json", b"{}"),
                ("declaration.json", b"{}"),
                ("candidate.tar", b"x"),
            ],
            [
                ("declaration.json", b"{}"),
                ("bundle.json", b"{}"),
                ("bundle.json", b"x"),
            ],
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.run_consumer(package(members=entries))

    def test_rejects_unexpected_trailing_content(self):
        with self.assertRaises(ValueError):
            self.run_consumer(package() + b"x" * 512)

    def test_rejects_untrusted_identity(self):
        with (
            mock.patch.dict(EXPECTED, {"repository_id": ""}),
            self.assertRaises(ValueError),
        ):
            self.run_consumer(package())

    def test_rejects_changed_archive(self):
        data = bytearray(package())
        pos = data.index(b"abc")
        data[pos : pos + 3] = b"xyz"
        with self.assertRaises(ValueError):
            self.run_consumer(data)

    def test_rejects_non_regular_and_nonzero_metadata(self):
        for offset, value in ((156, b"2"), (108, b"0000001\0"), (100, b"0000644\0")):
            data = bytearray(package())
            data[offset : offset + len(value)] = value
            data[148:156] = b"        "
            data[148:156] = f"{sum(data[:512]):06o}\0 ".encode()
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.run_consumer(data)

    def test_rejects_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            consumer.declaration(b'{"version":1,"version":1}', EXPECTED)

    def test_returns_sealed_archive(self):
        import fcntl

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transport"
            path.write_bytes(package())
            path.chmod(0o600)
            with (
                mock.patch.object(consumer, "verify_with_gh", return_value=b"verified"),
                mock.patch.object(consumer.policy, "require_verified_attestation"),
            ):
                result = consumer.consume(path, EXPECTED)
            fd = result["archive_fd"]
            try:
                self.assertEqual(
                    fcntl.fcntl(fd, consumer.hardware_relay_archive.F_GET_SEALS)
                    & consumer.hardware_relay_archive.SEALS,
                    consumer.hardware_relay_archive.SEALS,
                )
                with self.assertRaises(PermissionError):
                    os.write(fd, b"x")
                size = os.fstat(fd).st_size
                with self.assertRaises(OSError):
                    os.ftruncate(fd, size - 1)
                with self.assertRaises(OSError):
                    os.ftruncate(fd, size + 1)
            finally:
                os.close(fd)

    def test_verifier_failure_does_not_reach_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transport"
            path.write_bytes(package())
            path.chmod(0o600)
            with (
                mock.patch.object(consumer, "verify_with_gh", side_effect=ValueError),
                mock.patch.object(
                    consumer.policy, "require_verified_attestation"
                ) as policy,
            ):
                with self.assertRaises(ValueError):
                    consumer.consume(path, EXPECTED)
                policy.assert_not_called()

    def test_incomplete_seals_stop_before_verification(self):
        import fcntl

        real_fcntl = fcntl.fcntl

        def incomplete(fd, command, *args):
            if command == consumer.hardware_relay_archive.F_GET_SEALS:
                return 0
            return real_fcntl(fd, command, *args)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transport"
            path.write_bytes(package())
            path.chmod(0o600)
            with (
                mock.patch.object(fcntl, "fcntl", side_effect=incomplete),
                mock.patch.object(consumer, "verify_with_gh") as verify,
            ):
                with self.assertRaisesRegex(ValueError, "failed to seal"):
                    consumer.consume(path, EXPECTED)
                verify.assert_not_called()

    def test_snapshot_closes_source_if_memfd_creation_fails(self):
        opened = []
        real_open = os.open

        def track_open(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            opened.append(fd)
            return fd

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transport"
            path.write_bytes(package())
            path.chmod(0o600)
            with (
                mock.patch.object(consumer.os, "open", side_effect=track_open),
                mock.patch.object(
                    consumer, "sealed_fd", side_effect=OSError("memfd failed")
                ),
                self.assertRaises(OSError),
            ):
                consumer.snapshot(path)
            self.assertEqual(len(opened), 1)
            with self.assertRaises(OSError):
                os.fstat(opened[0])

    def test_synthetic_verifier_result_goes_through_real_policy(self):
        import hashlib

        def verifier(fd, _bundle, _expected):
            data = os.read(fd, consumer.DOCUMENT_LIMIT)
            return json.dumps(
                [
                    {
                        "verificationResult": {
                            "signature": {
                                "certificate": {
                                    "issuer": "https://token.actions.githubusercontent.com",
                                    "sourceRepositoryIdentifier": EXPECTED[
                                        "repository_id"
                                    ],
                                    "runInvocationURI": "https://github.com/example/hardware/actions/runs/123/attempts/2",
                                    "buildSignerURI": EXPECTED["workflow_uri"],
                                }
                            },
                            "statement": {
                                "_type": "https://in-toto.io/Statement/v1",
                                "predicateType": "https://slsa.dev/provenance/v1",
                                "subject": [
                                    {
                                        "name": "declaration.json",
                                        "digest": {
                                            "sha256": hashlib.sha256(data).hexdigest()
                                        },
                                    }
                                ],
                            },
                        }
                    }
                ]
            ).encode()

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "transport"
            path.write_bytes(package())
            path.chmod(0o600)
            with mock.patch.object(consumer, "verify_with_gh", side_effect=verifier):
                result = consumer.consume(path, EXPECTED)
                os.close(result["archive_fd"])
                with (
                    mock.patch.dict(EXPECTED, {"repository_id": "999"}),
                    self.assertRaises(ValueError),
                    mock.patch.object(
                        consumer,
                        "verify_with_gh",
                        side_effect=lambda fd, bundle, expected: verifier(
                            fd, bundle, expected
                        ).replace(b'"999"', b'"12345"'),
                    ),
                ):
                    consumer.consume(path, EXPECTED)

    def test_gh_command_uses_offline_bundle_and_required_flags(self):
        completed = mock.Mock()
        completed.returncode = 0
        paths = []

        def run(args, **kwargs):
            kwargs["stdout"].write(b"[]")
            bundle = Path(args[args.index("--bundle") + 1])
            paths.append(bundle)
            self.assertEqual(bundle.suffix, ".json")
            self.assertEqual(bundle.read_bytes(), b'{"bundle":true}')
            self.assertEqual(bundle.stat().st_mode & 0o777, 0o600)
            self.assertEqual(bundle.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(args[3], f"/proc/self/fd/{declaration_fd}")
            for flag in (
                "--repo",
                "--signer-workflow",
                "--signer-digest",
                "--source-digest",
                "--source-ref",
                "--deny-self-hosted-runners",
                "--format",
            ):
                self.assertIn(flag, args)
            return completed

        declaration_fd = consumer.sealed_fd()
        bundle_fd = consumer.sealed_fd()
        try:
            os.write(bundle_fd, b'{"bundle":true}')
            consumer.seal(bundle_fd)
            with mock.patch.object(consumer.subprocess, "run", side_effect=run):
                self.assertEqual(
                    consumer.verify_with_gh(declaration_fd, bundle_fd, EXPECTED), b"[]"
                )
            self.assertFalse(paths[0].exists())
            self.assertFalse(paths[0].parent.exists())
        finally:
            os.close(declaration_fd)
            os.close(bundle_fd)

    def test_bundle_is_removed_when_gh_fails(self):
        paths = []

        def fail(args, **_kwargs):
            paths.append(Path(args[args.index("--bundle") + 1]))
            raise OSError("synthetic failure")

        declaration_fd = consumer.sealed_fd()
        bundle_fd = consumer.sealed_fd()
        try:
            os.write(bundle_fd, b"{}")
            consumer.seal(bundle_fd)
            with (
                mock.patch.object(consumer.subprocess, "run", side_effect=fail),
                self.assertRaises(OSError),
            ):
                consumer.verify_with_gh(declaration_fd, bundle_fd, EXPECTED)
            self.assertFalse(paths[0].exists())
            self.assertFalse(paths[0].parent.exists())
        finally:
            os.close(declaration_fd)
            os.close(bundle_fd)


if __name__ == "__main__":
    unittest.main()

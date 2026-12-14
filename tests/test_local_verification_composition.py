import fcntl
import hashlib
import importlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / ".github/scripts/workflow"
sys.path.insert(0, str(SCRIPTS))

contract = importlib.import_module("hardware_relay_contract")
hosted_preflight = importlib.import_module("hosted_feature_preflight")
composition = importlib.import_module("local_verification_composition")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class LocalCompositionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.config = json.dumps(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {
                    "Labels": {"org.opencontainers.image.version": "45.abcdef012345"}
                },
            }
        ).encode()
        self.config_path = root / "config"
        self.config_path.write_bytes(self.config)
        self.manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": digest(self.config),
                    "size": len(self.config),
                },
            }
        ).encode()
        self.manifest_path = root / "manifest"
        self.manifest_path.write_bytes(self.manifest)
        self.index_path = root / "index"
        self.index = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": digest(self.manifest),
                        "size": len(self.manifest),
                        "platform": {"os": "linux", "architecture": "amd64"},
                    }
                ],
            }
        ).encode()
        self.index_path.write_bytes(self.index)
        self.target = {
            "version": "45.abcdef012345",
            "manifest": digest(self.manifest),
            "architecture": "x86_64",
            "kernel": "6.1-1.x86_64",
            "kernel_devel_sha256": "c" * 64,
        }
        self.declared_target = self.target.copy()
        self.image_expected = {"image_digest": digest(self.index)}
        self.target_expected = {
            "target_run_id": "31",
            "target_run_attempt": "2",
            "workflow_sha": "a" * 40,
        }
        self.producer_expected = {
            "repository_id": "1474434141",
            "producer": {
                "repository": "luminusOS/system-extensions",
                "commit": "b" * 40,
                "workflow": ".github/workflows/nvidia-open-handoff.yml",
                "run_id": 77,
                "attempt": 3,
            },
            "feature": "nvidia-driver",
            "source_ref": "refs/heads/main",
            "workflow_uri": "https://github.com/luminusOS/system-extensions/.github/workflows/nvidia-open-handoff.yml@refs/heads/main",
        }
        self.files = {name: name.encode() for name in contract.FILES}
        self.archive_manifest = {
            "schema": 1,
            "target": self.target,
            "producer": self.producer_expected["producer"],
            "files": {
                name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                for name, data in self.files.items()
            },
        }
        self.calls = []
        self.fds = []
        self.addCleanup(self.close_fds)

    def close_fds(self):
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass

    def hosted_expectations(self):
        image = {
            "repository": "luminusOS/images",
            "repository_id": "1118572971",
            "workflow": ".github/workflows/publish.yml",
            "source_sha": "a" * 40,
            "source_ref": "refs/heads/main",
            "run_id": 1,
            "run_attempt": 1,
            "image_digest": digest(self.index),
            "candidate_key_sha256": "c" * 64,
        }
        return image, self.target_expected, self.producer_expected

    def candidate_mock(self, candidate, signature, bundle, *, expected):
        self.calls.append("image")
        self.assertEqual(expected, self.image_expected)
        return {
            "image_digest": expected["image_digest"],
            "candidate_sha256": "synthetic",
        }

    def target_mock(self, raw, bundle, *, expected_manifest, **identity):
        self.calls.append("target")
        self.assertEqual(identity, self.target_expected)
        if self.target["manifest"] != expected_manifest:
            raise ValueError("target mismatch")
        return self.target.copy()

    def producer_mock(self, path, expected):
        self.calls.append("producer")
        if expected != {**self.producer_expected, "target": self.declared_target}:
            raise ValueError("producer mismatch")
        fd = os.memfd_create("synthetic-archive", os.MFD_ALLOW_SEALING)
        with (
            os.fdopen(os.dup(fd), "wb") as stream,
            tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as tar,
        ):
            manifest = (
                json.dumps(
                    self.archive_manifest, sort_keys=True, separators=(",", ":")
                ).encode()
                + b"\n"
            )
            for name, data in [("candidate.json", manifest), *self.files.items()]:
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o600
                tar.addfile(info, io.BytesIO(data))
        fcntl.fcntl(
            fd,
            composition.hardware_relay_archive.F_ADD_SEALS,
            composition.hardware_relay_archive.SEALS,
        )
        os.lseek(fd, 0, os.SEEK_SET)
        self.fds.append(fd)
        return {"feature": expected["feature"], "archive_fd": fd}

    def invoke(self):
        return composition.verify_local(
            candidate="candidate",
            signature="signature",
            candidate_bundle="image-bundle",
            index_path=self.index_path,
            manifest_path=self.manifest_path,
            config_path=self.config_path,
            target_raw=b"untrusted synthetic target",
            target_bundle=b"synthetic bundle",
            private_path="private",
            image_expected=self.image_expected,
            target_expected=self.target_expected,
            producer_expected=self.producer_expected,
        )

    def patches(self):
        return (
            patch.object(
                composition.image_candidate_identity,
                "verify_candidate",
                side_effect=self.candidate_mock,
            ),
            patch.object(
                composition.target_attestation_consumer,
                "verify_target",
                side_effect=self.target_mock,
            ),
            patch.object(
                composition.private_declaration_consumer,
                "consume",
                side_effect=self.producer_mock,
            ),
        )

    def test_authenticated_oci_then_target_then_producer(self):
        image, target, producer = self.patches()
        with image, target, producer:
            result = self.invoke()
        self.assertEqual(self.calls, ["image", "target", "producer"])
        self.assertEqual(result["archive_fd"], self.fds[0])
        self.assertEqual(json.loads(result["target_shape"].canonical_json), self.target)
        self.assertEqual(
            json.loads(result["record_shape"].canonical_json)["archive_size"],
            os.fstat(result["archive_fd"]).st_size,
        )
        os.fstat(result["archive_fd"])
        self.assertNotIn("target", self.producer_expected)

    def test_image_and_target_can_be_verified_before_relay_access(self):
        image, target, producer = self.patches()
        with (
            image,
            target,
            producer as producer_verify,
            patch.object(composition.nvidia_relay_consume, "fetch_receipt") as fetch,
        ):
            verified = composition.verify_image_target(
                candidate="candidate",
                signature="signature",
                candidate_bundle="image-bundle",
                index_path=self.index_path,
                manifest_path=self.manifest_path,
                config_path=self.config_path,
                target_raw=b"target",
                target_bundle=b"bundle",
                image_expected=self.image_expected,
                target_expected=self.target_expected,
            )
        self.assertEqual(verified, self.target)
        self.assertEqual(self.calls, ["image", "target"])
        producer_verify.assert_not_called()
        fetch.assert_not_called()

    def test_local_archive_consumption_closes_verified_descriptor(self):
        image, target, producer = self.patches()
        original = composition.verify_local

        def verify(**kwargs):
            return original(**kwargs)

        with (
            image,
            target,
            producer,
            patch.object(composition, "verify_local", side_effect=verify),
            composition.open_local_archive(
                candidate="candidate",
                signature="signature",
                candidate_bundle="image-bundle",
                index_path=self.index_path,
                manifest_path=self.manifest_path,
                config_path=self.config_path,
                target_raw=b"untrusted synthetic target",
                target_bundle=b"synthetic bundle",
                private_path="private",
                image_expected=self.image_expected,
                target_expected=self.target_expected,
                producer_expected=self.producer_expected,
            ) as archive,
        ):
            self.assertEqual(
                archive.extractfile(contract.FILES[0]).read(),
                self.files[contract.FILES[0]],
            )
            with self.assertRaises(OSError):
                os.write(self.fds[-1], b"tamper")
        with self.assertRaises(OSError):
            os.fstat(self.fds[-1])

    def test_verified_local_exposes_same_sealed_descriptor_only_in_context(self):
        fd = self.producer_mock(
            "private", {**self.producer_expected, "target": self.target}
        )["archive_fd"]
        with (
            patch.object(composition, "verify_local", return_value={"archive_fd": fd}),
            composition.open_verified_local() as result,
        ):
            self.assertEqual(result["archive_fd"], fd)
            with self.assertRaises(OSError):
                os.write(fd, b"tamper")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_local_archive_closes_descriptor_when_consumer_fails(self):
        fd = self.producer_mock(
            "private", {**self.producer_expected, "target": self.target}
        )["archive_fd"]
        with (
            patch.object(composition, "verify_local", return_value={"archive_fd": fd}),
            self.assertRaisesRegex(RuntimeError, "consumer failed"),
            composition.open_local_archive(),
        ):
            raise RuntimeError("consumer failed")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_local_archive_does_not_expose_data_when_verification_fails(self):
        with (
            patch.object(
                composition, "verify_local", side_effect=ValueError("rejected")
            ),
            self.assertRaises(ValueError),
            composition.open_local_archive(),
        ):
            self.fail("unverified archive was exposed")

    def test_relay_download_does_not_authorize_archive(self):
        relay = composition.nvidia_relay_consume
        receipt = {"archive_size": 10240, "archive_sha256": "a" * 64}
        paths = []

        def fetch(client, key, path, received, expected_hash):
            self.assertIsNone(expected_hash)
            self.assertEqual(received, receipt)
            path.write_bytes(b"x" * 10240)
            path.chmod(0o600)
            paths.append(path)

        with (
            patch.object(composition, "verify_image_target"),
            patch.object(relay, "fetch_receipt", return_value=receipt),
            patch.object(relay, "validate_receipt"),
            patch.object(relay, "fetch_archive", side_effect=fetch),
            patch.object(
                composition, "verify_local", side_effect=ValueError("untrusted")
            ),
            self.assertRaises(ValueError),
            composition.open_relay_archive(
                object(), producer_expected=self.producer_expected
            ),
        ):
            self.fail("unverified relay object was exposed")
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())

    def test_relay_path_uses_independent_identity_and_verified_archive(self):
        relay = composition.nvidia_relay_consume
        prefix = "private-envelopes/v1/1474434141/77/3"
        receipt = {
            "schema": 1,
            "archive_key": prefix + "/candidate.tar",
            "archive_sha256": "a" * 64,
            "archive_size": 10240,
            "jti": "test",
            "received_at": 1,
            "repository_id": "1474434141",
            "repository": "luminusOS/system-extensions",
            "workflow_ref": self.producer_expected["workflow_uri"].removeprefix(
                "https://github.com/"
            ),
            "ref": "refs/heads/main",
            "sha": "b" * 40,
            "run_id": "77",
            "run_attempt": "3",
        }
        result = self.producer_mock(
            "private", {**self.producer_expected, "target": self.target}
        )

        def fetch(client, key, path, received, expected_hash):
            self.assertEqual(key, prefix + "/candidate.tar")
            path.write_bytes(b"x" * 10240)
            path.chmod(0o600)

        with (
            patch.object(composition, "verify_image_target"),
            patch.object(relay, "fetch_receipt", return_value=receipt) as get_receipt,
            patch.object(
                relay, "validate_receipt", wraps=relay.validate_receipt
            ) as validate,
            patch.object(relay, "fetch_archive", side_effect=fetch),
            patch.object(composition, "verify_local", return_value=result) as verify,
        ):
            with composition.open_relay_archive(
                object(), producer_expected=self.producer_expected
            ) as archive:
                self.assertEqual(
                    archive.extractfile(contract.FILES[0]).read(),
                    self.files[contract.FILES[0]],
                )
            self.assertEqual(get_receipt.call_args.args[1], prefix + "/receipt.json")
            self.assertEqual(
                validate.call_args.args[3],
                composition.private_declaration_consumer.ENVELOPE_LIMIT,
            )
            self.assertEqual(
                verify.call_args.kwargs["producer_expected"], self.producer_expected
            )
            self.assertFalse(verify.call_args.kwargs["private_path"].exists())

    def test_relay_rejects_unapproved_producer_before_fetch(self):
        self.producer_expected["repository_id"] = "1"
        with patch.object(composition.nvidia_relay_consume, "fetch_receipt") as fetch:
            with (
                self.assertRaises(ValueError),
                composition.open_relay_archive(
                    object(), producer_expected=self.producer_expected
                ),
            ):
                self.fail("unapproved producer was exposed")
            fetch.assert_not_called()

    def test_relay_rejects_old_mixed_and_wrong_id_before_any_io(self):
        old = "luminusOS/hardware-support"
        new = "luminusOS/system-extensions"
        for repository, workflow_repository, repository_id in (
            (old, old, "1474434141"),
            (old, new, "1474434141"),
            (new, old, "1474434141"),
            (new, new, "1474434142"),
        ):
            expected = {
                **self.producer_expected,
                "repository_id": repository_id,
                "producer": {
                    **self.producer_expected["producer"],
                    "repository": repository,
                },
                "workflow_uri": self.producer_expected["workflow_uri"].replace(
                    new, workflow_repository
                ),
            }
            with (
                self.subTest(
                    repository=repository,
                    workflow_repository=workflow_repository,
                    repository_id=repository_id,
                ),
                patch.object(composition, "verify_image_target") as verify,
                patch.object(
                    composition.nvidia_relay_consume, "fetch_receipt"
                ) as fetch,
                self.assertRaises(ValueError),
                composition.open_verified_relay(object(), producer_expected=expected),
            ):
                self.fail("unapproved producer was accepted")
            verify.assert_not_called()
            fetch.assert_not_called()

    def test_relay_exposes_verified_descriptor_and_closes_it(self):
        relay = composition.nvidia_relay_consume
        result = self.producer_mock(
            "private", {**self.producer_expected, "target": self.target}
        )
        fd = result["archive_fd"]

        def fetch(client, key, path, receipt, expected_hash):
            path.write_bytes(b"envelope")
            path.chmod(0o600)

        with (
            patch.object(composition, "verify_image_target"),
            patch.object(relay, "fetch_receipt", return_value={}),
            patch.object(relay, "validate_receipt"),
            patch.object(relay, "fetch_archive", side_effect=fetch),
            patch.object(composition, "verify_local", return_value=result),
            composition.open_verified_relay(
                object(), producer_expected=self.producer_expected
            ) as verified,
        ):
            self.assertEqual(verified["archive_fd"], fd)
            with self.assertRaises(OSError):
                os.write(fd, b"tamper")
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_relay_rejects_invalid_receipt_before_downloading_archive(self):
        relay = composition.nvidia_relay_consume
        with (
            patch.object(composition, "verify_image_target") as verify,
            patch.object(relay, "fetch_receipt", return_value={}) as receipt,
            patch.object(
                relay, "validate_receipt", wraps=relay.validate_receipt
            ) as validate,
            patch.object(relay, "fetch_archive") as fetch,
        ):
            with (
                self.assertRaises(ValueError),
                composition.open_relay_archive(
                    object(), producer_expected=self.producer_expected
                ),
            ):
                self.fail("invalid relay receipt was accepted")
            fetch.assert_not_called()
            verify.assert_called_once()
            receipt.assert_called_once()
            validate.assert_called_once()

    def test_relay_enforces_envelope_limit_before_download(self):
        relay = composition.nvidia_relay_consume
        prefix = "private-envelopes/v1/1474434141/77/3"
        receipt = {
            "schema": 1,
            "archive_key": prefix + "/candidate.tar",
            "archive_sha256": "a" * 64,
            "archive_size": composition.private_declaration_consumer.ENVELOPE_LIMIT,
            "jti": "test",
            "received_at": 1,
            "repository_id": "1474434141",
            "repository": "luminusOS/system-extensions",
            "workflow_ref": self.producer_expected["workflow_uri"].removeprefix(
                "https://github.com/"
            ),
            "ref": "refs/heads/main",
            "sha": "b" * 40,
            "run_id": "77",
            "run_attempt": "3",
        }
        with (
            patch.object(composition, "verify_image_target"),
            patch.object(relay, "fetch_receipt", return_value=receipt),
            patch.object(
                relay, "fetch_archive", side_effect=ValueError("reached download")
            ) as fetch,
            self.assertRaisesRegex(ValueError, "reached download"),
            composition.open_verified_relay(
                object(), producer_expected=self.producer_expected
            ),
        ):
            self.fail("unverified envelope accepted")
        fetch.assert_called_once()
        receipt["archive_size"] += 1
        with (
            patch.object(composition, "verify_image_target"),
            patch.object(relay, "fetch_receipt", return_value=receipt),
            patch.object(relay, "fetch_archive") as fetch,
            self.assertRaises(ValueError),
            composition.open_verified_relay(
                object(), producer_expected=self.producer_expected
            ),
        ):
            self.fail("oversized envelope accepted")
        fetch.assert_not_called()

    def test_relay_rejects_unverified_image_before_network(self):
        with (
            patch.object(
                composition,
                "verify_image_target",
                side_effect=ValueError("untrusted image"),
            ),
            patch.object(composition.nvidia_relay_consume, "fetch_receipt") as fetch,
            self.assertRaisesRegex(ValueError, "untrusted image"),
            composition.open_verified_relay(
                object(), producer_expected=self.producer_expected
            ),
        ):
            self.fail("untrusted image accepted")
        fetch.assert_not_called()

    def test_relay_rejects_target_before_network(self):
        self.target["manifest"] = "sha256:" + "9" * 64
        image, target, producer = self.patches()
        with (
            image,
            target,
            producer,
            patch.object(composition.nvidia_relay_consume, "fetch_receipt") as fetch,
            self.assertRaisesRegex(ValueError, "target mismatch"),
            composition.open_verified_relay(
                object(),
                candidate="candidate",
                signature="signature",
                candidate_bundle="image-bundle",
                index_path=self.index_path,
                manifest_path=self.manifest_path,
                config_path=self.config_path,
                target_raw=b"target",
                target_bundle=b"bundle",
                image_expected=self.image_expected,
                target_expected=self.target_expected,
                producer_expected=self.producer_expected,
            ),
        ):
            self.fail("untrusted target accepted")
        self.assertEqual(self.calls, ["image", "target"])
        fetch.assert_not_called()

    def test_authorized_relay_selects_independent_policy_expectations(self):
        @contextmanager
        def relay(client, **evidence):
            self.assertEqual(evidence["image_expected"], self.image_expected)
            self.assertEqual(evidence["target_expected"], self.target_expected)
            self.assertEqual(evidence["producer_expected"], self.producer_expected)
            yield "verified"

        with (
            patch.object(
                composition.testing_feature_policy,
                "admission_for",
                return_value=(
                    self.image_expected,
                    self.target_expected,
                    self.producer_expected,
                ),
            ) as select,
            patch.object(composition, "open_verified_relay", side_effect=relay),
            composition.open_authorized_relay(
                object(), admission_id="approved"
            ) as result,
        ):
            self.assertEqual(result, "verified")
        select.assert_called_once_with("approved")

    def test_authorized_preflight_selects_policy_before_verification(self):
        with (
            patch.object(
                composition.testing_feature_policy,
                "admission_for",
                return_value=(
                    self.image_expected,
                    self.target_expected,
                    self.producer_expected,
                ),
            ) as select,
            patch.object(
                composition, "verify_image_target", return_value=self.target
            ) as verify,
        ):
            result = composition.verify_authorized_image_target(
                "approved", candidate="untrusted"
            )
        self.assertEqual(result, self.target)
        select.assert_called_once_with("approved")
        self.assertEqual(verify.call_args.kwargs["image_expected"], self.image_expected)
        self.assertEqual(
            verify.call_args.kwargs["target_expected"], self.target_expected
        )

    def test_authorized_preflight_rejects_caller_expectations(self):
        for field in ("image_expected", "target_expected"):
            with (
                self.subTest(field=field),
                patch.object(composition, "verify_image_target") as verify,
                self.assertRaises(ValueError),
            ):
                composition.verify_authorized_image_target("approved", **{field: {}})
            verify.assert_not_called()

    def test_hosted_preflight_reads_evidence_and_uses_authorized_identity(self):
        root = Path(self.tmp.name) / "evidence"
        root.mkdir()
        for name in hosted_preflight.FILES:
            (root / name).write_bytes(name.encode())
        with (
            patch.object(
                composition.testing_feature_policy,
                "admission_for",
                return_value=self.hosted_expectations(),
            ),
            patch.object(
                composition, "verify_authorized_image_target", return_value=self.target
            ) as verify,
        ):
            hosted_preflight.verify("approved", root)
        self.assertEqual(verify.call_args.args, ("approved",))
        self.assertEqual(verify.call_args.kwargs["target_raw"], b"target.json")
        self.assertEqual(verify.call_args.kwargs["target_bundle"], b"target.bundle")
        self.assertEqual(verify.call_args.kwargs["candidate"], root / "candidate.json")
        self.assertNotIn("image_expected", verify.call_args.kwargs)

    def test_assemble_evidence_uses_explicit_separate_sources(self):
        root = Path(self.tmp.name)
        groups = {
            "candidate": ("candidate.json", "candidate.json.sig"),
            "attestation": ("candidate.bundle",),
            "target": ("target.json", "target.bundle"),
            "oci": ("index.json", "manifest.json", "config.json"),
        }
        for group, names in groups.items():
            directory = root / group
            directory.mkdir()
            for name in names:
                (directory / name).write_bytes(name.encode())
        output = root / "assembled"
        hosted_preflight.assemble(output, **{name: root / name for name in groups})
        self.assertEqual(
            {p.name for p in output.iterdir()}, set(hosted_preflight.FILES)
        )
        for name in hosted_preflight.FILES:
            self.assertEqual((output / name).read_bytes(), name.encode())

    def test_assemble_evidence_rejects_missing_and_symlinked_inputs(self):
        root = Path(self.tmp.name)
        for group in ("candidate", "attestation", "target", "oci"):
            (root / group).mkdir()
        (root / "candidate" / "candidate.json").symlink_to(root / "other")
        with self.assertRaises(OSError):
            hosted_preflight.assemble(
                root / "assembled",
                **{
                    name: root / name
                    for name in ("candidate", "attestation", "target", "oci")
                },
            )
        self.assertFalse((root / "assembled").exists())

    def test_assemble_evidence_rejects_each_missing_file(self):
        root = Path(self.tmp.name)
        sources = {name: root / name for name in hosted_preflight.SOURCES}
        for group, names in hosted_preflight.SOURCES.items():
            sources[group].mkdir()
            for name in names:
                (sources[group] / name).write_bytes(name.encode())
        for group, names in hosted_preflight.SOURCES.items():
            for name in names:
                with self.subTest(missing=name):
                    path = sources[group] / name
                    path.unlink()
                    with self.assertRaises(FileNotFoundError):
                        hosted_preflight.assemble(root / "assembled", **sources)
                    self.assertFalse((root / "assembled").exists())
                    path.write_bytes(name.encode())

    def test_assemble_evidence_rejects_symlinked_source_directory(self):
        root = Path(self.tmp.name)
        sources = {name: root / name for name in hosted_preflight.SOURCES}
        for group, names in hosted_preflight.SOURCES.items():
            sources[group].mkdir()
            for name in names:
                (sources[group] / name).write_bytes(name.encode())
        for group, original in sources.items():
            with self.subTest(group=group):
                moved = root / "redirected"
                original.rename(moved)
                original.symlink_to(moved, target_is_directory=True)
                try:
                    with self.assertRaises(OSError):
                        hosted_preflight.assemble(root / "assembled", **sources)
                    self.assertFalse((root / "assembled").exists())
                finally:
                    original.unlink()
                    moved.rename(original)

    def test_artifact_coordinates_reject_invalid_run_and_attempt(self):
        image = {**self.image_expected, "run_id": 21, "run_attempt": 3}
        for group, key in (
            ("image", "run_id"),
            ("image", "run_attempt"),
            ("target", "target_run_id"),
            ("target", "target_run_attempt"),
        ):
            with self.subTest(field=key):
                bad_image = image.copy()
                bad_target = self.target_expected.copy()
                (bad_image if group == "image" else bad_target)[key] = "0"
                with (
                    patch.object(
                        composition.testing_feature_policy,
                        "admission_for",
                        return_value=(bad_image, bad_target, self.producer_expected),
                    ),
                    self.assertRaises(ValueError),
                ):
                    hosted_preflight.artifact_coordinates("approved")

    def test_artifact_coordinates_come_only_from_admission_policy(self):
        image = {**self.image_expected, "run_id": 21, "run_attempt": 3}
        with patch.object(
            composition.testing_feature_policy,
            "admission_for",
            return_value=(image, self.target_expected, self.producer_expected),
        ):
            coords = hosted_preflight.artifact_coordinates("approved")
        self.assertEqual(coords["image_run_id"], "21")
        self.assertEqual(coords["image_attempt"], "3")
        self.assertEqual(
            coords["target_run_id"], str(self.target_expected["target_run_id"])
        )
        self.assertEqual(
            coords["target_attempt"], str(self.target_expected["target_run_attempt"])
        )

    def test_hosted_preflight_rejects_symlinked_target(self):
        root = Path(self.tmp.name) / "evidence"
        root.mkdir()
        for name in hosted_preflight.FILES:
            (root / name).write_bytes(b"data")
        (root / "target.json").unlink()
        (root / "target.json").symlink_to(root / "candidate.json")
        with (
            patch.object(
                composition.testing_feature_policy,
                "admission_for",
                return_value=self.hosted_expectations(),
            ),
            patch.object(composition, "verify_authorized_image_target") as verify,
            self.assertRaises(OSError),
        ):
            hosted_preflight.verify("approved", root)
        verify.assert_not_called()

    def test_hosted_preflight_rejects_unknown_admission_before_reading_files(self):
        with (
            patch.dict(composition.testing_feature_policy.ADMISSIONS, {}, clear=True),
            patch.object(hosted_preflight.image_candidate_identity, "_read") as read,
            self.assertRaisesRegex(ValueError, "unapproved admission"),
        ):
            hosted_preflight.verify("unknown", Path(self.tmp.name) / "missing")
        read.assert_not_called()

    def test_hosted_producer_preflight_uses_authorized_relay(self):
        root = Path(self.tmp.name) / "evidence"
        root.mkdir()
        for name in hosted_preflight.FILES:
            (root / name).write_bytes(name.encode())

        @contextmanager
        def relay(client, **evidence):
            self.assertIs(client, relay_client)
            self.assertEqual(evidence["admission_id"], "approved")
            self.assertEqual(evidence["target_raw"], b"target.json")
            yield {"feature": "nvidia-driver"}

        relay_client = object()
        with (
            patch.object(
                composition.testing_feature_policy,
                "admission_for",
                return_value=self.hosted_expectations(),
            ),
            patch.object(composition, "open_authorized_relay", side_effect=relay),
        ):
            hosted_preflight.verify_producer("approved", root, relay_client)

    def test_authorized_relay_rejects_expectation_overrides_before_network(self):
        for field in ("image_expected", "target_expected", "producer_expected"):
            with (
                self.subTest(field=field),
                patch.object(composition, "open_verified_relay") as relay,
                self.assertRaisesRegex(ValueError, "expectations cannot be supplied"),
                composition.open_authorized_relay(
                    object(), admission_id="approved", **{field: {}}
                ),
            ):
                self.fail("override accepted")
            relay.assert_not_called()

    def test_unapproved_admission_stops_before_relay_access(self):
        with (
            patch.dict(composition.testing_feature_policy.ADMISSIONS, {}, clear=True),
            patch.object(composition.nvidia_relay_consume, "fetch_receipt") as fetch,
            patch.object(composition, "verify_image_target") as verify,
            self.assertRaisesRegex(ValueError, "unapproved admission"),
            composition.open_authorized_relay(object(), admission_id="unknown"),
        ):
            self.fail("unapproved admission accepted")
        fetch.assert_not_called()
        verify.assert_not_called()

    def test_image_mismatch_blocks_target_and_producer(self):
        self.image_expected["image_digest"] = "sha256:" + "0" * 64
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, ["image"])

    def test_unlinked_manifest_blocks_target_and_producer(self):
        self.manifest_path.write_bytes(self.manifest + b" ")
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, ["image"])

    def test_wrong_target_blocks_producer(self):
        self.target["manifest"] = "sha256:" + "9" * 64
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, ["image", "target"])

    def test_wrong_platform_config_blocks_producer(self):
        self.config_path.write_bytes(self.config + b" ")
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, ["image", "target"])

    def test_declaration_target_mismatch_blocks_release_of_archive(self):
        self.declared_target["kernel"] = "different-kernel"
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, ["image", "target", "producer"])
        self.assertEqual(self.fds, [])

    def test_caller_cannot_supply_declaration_target_as_expectation(self):
        self.producer_expected["target"] = self.target
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, [])

    def test_failure_at_each_mocked_authentication_stops_later_steps(self):
        for failed in ("image", "target", "producer"):
            self.calls.clear()
            image, target, producer = self.patches()
            with image as im, target as tg, producer as pr:
                {"image": im, "target": tg, "producer": pr}[
                    failed
                ].side_effect = ValueError(failed)
                with self.assertRaises(ValueError):
                    self.invoke()
            self.assertEqual(
                self.calls,
                {
                    "image": [],
                    "target": ["image"],
                    "producer": ["image", "target"],
                }[failed],
            )

    def test_invalid_consumer_result_closes_fd(self):
        image, target, producer = self.patches()
        with image, target, producer as mocked:

            def bad_result(*args):
                result = self.producer_mock(*args)
                result["feature"] = "wrong"
                return result

            mocked.side_effect = bad_result
            with self.assertRaises(ValueError):
                self.invoke()
        with self.assertRaises(OSError):
            os.fstat(self.fds[0])

    def test_authenticated_archive_with_wrong_manifest_producer_is_rejected(self):
        self.archive_manifest["producer"] = {
            **self.producer_expected["producer"],
            "commit": "d" * 40,
        }
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        with self.assertRaises(OSError):
            os.fstat(self.fds[-1])

    def test_authenticated_archive_with_tampered_member_is_rejected(self):
        self.files[contract.FILES[0]] = b"malicious replacement"
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        with self.assertRaises(OSError):
            os.fstat(self.fds[-1])

    def test_authenticated_archive_missing_policy_member_is_rejected(self):
        del self.files[contract.FILES[0]]
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        with self.assertRaises(OSError):
            os.fstat(self.fds[-1])

    def test_unsealed_archive_is_rejected_and_closed(self):
        image, target, producer = self.patches()
        with image, target, producer as mocked:

            def unsealed(*args):
                fd = os.memfd_create("unsealed", os.MFD_ALLOW_SEALING)
                self.fds.append(fd)
                return {"archive_fd": fd, "feature": "nvidia-driver"}

            mocked.side_effect = unsealed
            with self.assertRaises(ValueError):
                self.invoke()
        with self.assertRaises(OSError):
            os.fstat(self.fds[-1])

    def test_unapproved_producer_policy_is_rejected(self):
        self.producer_expected["repository_id"] = "123"
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()

    def test_verify_local_rejects_wrong_id_before_image_verification(self):
        self.producer_expected["repository_id"] = "1474434142"
        with (
            patch.object(composition, "verify_image_target") as verify,
            self.assertRaises(ValueError),
        ):
            self.invoke()
        verify.assert_not_called()

    def test_malformed_producer_is_rejected_before_image_verification(self):
        self.producer_expected["producer"]["commit"] = "invalid"
        image, target, producer = self.patches()
        with image, target, producer, self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.calls, [])

    def test_out_of_range_producer_ids_are_rejected_before_image_verification(self):
        for field in ("run_id", "attempt"):
            for value in (0, True, 2**63):
                with self.subTest(field=field, value=value):
                    self.calls.clear()
                    original = self.producer_expected["producer"][field]
                    self.producer_expected["producer"][field] = value
                    try:
                        image, target, producer = self.patches()
                        with image, target, producer, self.assertRaises(ValueError):
                            self.invoke()
                        self.assertEqual(self.calls, [])
                    finally:
                        self.producer_expected["producer"][field] = original

    def test_synthetic_non_driver_composition_and_cross_feature_rejection(self):
        feature = "test-service"
        self.producer_expected["feature"] = feature
        self.files = {"service.raw": b"synthetic non-driver payload"}
        self.archive_manifest = {
            "schema": 2,
            "feature_id": feature,
            "target": self.target,
            "producer": self.producer_expected["producer"],
            "files": {
                name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                for name, data in self.files.items()
            },
        }
        policy = composition.testing_feature_policy
        entry = policy.Producer(
            1474434141,
            "luminusOS/system-extensions",
            self.producer_expected["workflow_uri"].removeprefix("https://github.com/"),
            ("service.raw",),
            2,
        )
        with patch.dict(policy.PRODUCERS, {feature: entry}):
            image, target, producer = self.patches()
            with image, target, producer:
                result = self.invoke()
            self.assertEqual(result["feature"], feature)
            with (
                patch.object(composition, "verify_local", return_value=result),
                composition.open_local_archive() as archive,
            ):
                self.assertEqual(
                    archive.extractfile("service.raw").read(),
                    b"synthetic non-driver payload",
                )
            with self.assertRaises(OSError):
                os.fstat(result["archive_fd"])
            self.archive_manifest["feature_id"] = "other-service"
            image, target, producer = self.patches()
            with image, target, producer, self.assertRaises(ValueError):
                self.invoke()
            with self.assertRaises(OSError):
                os.fstat(self.fds[-1])

    def test_real_consumer_verified_declaration_binds_archive(self):
        result = self.producer_mock(
            "private", {**self.producer_expected, "target": self.target}
        )
        fd = result["archive_fd"]
        archive = os.pread(fd, os.fstat(fd).st_size, 0)
        os.close(fd)
        self.fds.remove(fd)
        self.calls.clear()
        declaration = json.dumps(
            {
                "version": 1,
                "nonce": "d" * 64,
                "feature": "nvidia-driver",
                "archive": {
                    "sha256": hashlib.sha256(archive).hexdigest(),
                    "size": len(archive),
                },
                "producer": self.producer_expected["producer"],
                "target": self.target,
            }
        ).encode()
        outer = io.BytesIO()
        with tarfile.open(fileobj=outer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in (
                ("declaration.json", declaration),
                ("bundle.json", b"{}"),
                ("candidate.tar", archive),
            ):
                info = tarfile.TarInfo(name)
                info.mode, info.size = 0o600, len(data)
                tar.addfile(info, io.BytesIO(data))
        path = Path(self.tmp.name) / "private"
        path.write_bytes(outer.getvalue())
        path.chmod(0o600)
        expected = self.producer_expected
        verification = json.dumps(
            [
                {
                    "verificationResult": {
                        "signature": {
                            "certificate": {
                                "issuer": "https://token.actions.githubusercontent.com",
                                "sourceRepositoryIdentifier": expected["repository_id"],
                                "runInvocationURI": "https://github.com/luminusOS/system-extensions/actions/runs/77/attempts/3",
                                "buildSignerURI": expected["workflow_uri"],
                            }
                        },
                        "statement": {
                            "_type": "https://in-toto.io/Statement/v1",
                            "predicateType": "https://slsa.dev/provenance/v1",
                            "subject": [
                                {
                                    "name": "declaration.json",
                                    "digest": {
                                        "sha256": hashlib.sha256(
                                            declaration
                                        ).hexdigest()
                                    },
                                }
                            ],
                        },
                    }
                }
            ]
        ).encode()
        original_invoke = composition.verify_local

        def invoke_with_path(**kwargs):
            kwargs["private_path"] = path
            return original_invoke(**kwargs)

        image, target, _ = self.patches()
        with (
            image,
            target,
            patch.object(composition, "verify_local", side_effect=invoke_with_path),
            patch.object(
                composition.private_declaration_consumer,
                "verify_with_gh",
                return_value=verification,
            ),
        ):
            verified = self.invoke()
        self.fds.append(verified["archive_fd"])
        self.assertEqual(os.read(verified["archive_fd"], len(archive)), archive)
        prefix = "private-envelopes/v1/1474434141/77/3"
        envelope = outer.getvalue()
        receipt = {
            "schema": 1,
            "archive_key": prefix + "/candidate.tar",
            "archive_sha256": hashlib.sha256(envelope).hexdigest(),
            "archive_size": len(envelope),
            "jti": "synthetic",
            "received_at": 1,
            "repository_id": expected["repository_id"],
            "repository": expected["producer"]["repository"],
            "workflow_ref": expected["workflow_uri"].removeprefix(
                "https://github.com/"
            ),
            "ref": expected["source_ref"],
            "sha": expected["producer"]["commit"],
            "run_id": "77",
            "run_attempt": "3",
        }

        class Client:
            @contextmanager
            def get(self, key):
                if key == prefix + "/receipt.json":
                    data = (
                        json.dumps(receipt, sort_keys=True, separators=(",", ":"))
                        + "\n"
                    ).encode()
                elif key == prefix + "/candidate.tar":
                    data = envelope
                else:
                    raise AssertionError("unexpected key")
                with io.BytesIO(data) as stream:
                    yield stream

        image, target, _ = self.patches()
        with (
            image,
            target,
            patch.object(
                composition.private_declaration_consumer,
                "verify_with_gh",
                return_value=verification,
            ),
            composition.open_relay_archive(
                Client(),
                candidate="candidate",
                signature="signature",
                candidate_bundle="image-bundle",
                index_path=self.index_path,
                manifest_path=self.manifest_path,
                config_path=self.config_path,
                target_raw=b"target",
                target_bundle=b"bundle",
                image_expected=self.image_expected,
                target_expected=self.target_expected,
                producer_expected=self.producer_expected,
            ) as tar,
        ):
            self.assertEqual(
                tar.extractfile(contract.FILES[0]).read(), self.files[contract.FILES[0]]
            )
        envelope = archive
        receipt["archive_sha256"] = hashlib.sha256(envelope).hexdigest()
        receipt["archive_size"] = len(envelope)
        image, target, _ = self.patches()
        with (
            image,
            target,
            patch.object(
                composition.private_declaration_consumer, "verify_with_gh"
            ) as verify,
            self.assertRaises(ValueError),
            composition.open_relay_archive(
                Client(),
                candidate="candidate",
                signature="signature",
                candidate_bundle="image-bundle",
                index_path=self.index_path,
                manifest_path=self.manifest_path,
                config_path=self.config_path,
                target_raw=b"target",
                target_bundle=b"bundle",
                image_expected=self.image_expected,
                target_expected=self.target_expected,
                producer_expected=self.producer_expected,
            ),
        ):
            self.fail("legacy candidate accepted as an envelope")
        verify.assert_not_called()
        envelope = outer.getvalue()
        receipt["archive_size"] = len(envelope)
        offset = envelope.index(archive) + 512
        envelope = (
            envelope[:offset] + bytes([envelope[offset] ^ 1]) + envelope[offset + 1 :]
        )
        receipt["archive_sha256"] = hashlib.sha256(envelope).hexdigest()
        image, target, _ = self.patches()
        with (
            image,
            target,
            patch.object(
                composition.private_declaration_consumer,
                "verify_with_gh",
                return_value=verification,
            ),
            self.assertRaises(ValueError),
            composition.open_relay_archive(
                Client(),
                candidate="candidate",
                signature="signature",
                candidate_bundle="image-bundle",
                index_path=self.index_path,
                manifest_path=self.manifest_path,
                config_path=self.config_path,
                target_raw=b"target",
                target_bundle=b"bundle",
                image_expected=self.image_expected,
                target_expected=self.target_expected,
                producer_expected=self.producer_expected,
            ),
        ):
            self.fail("forged receipt authorized altered payload")


if __name__ == "__main__":
    unittest.main()

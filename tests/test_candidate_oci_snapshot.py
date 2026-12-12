import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parents[1]
    / ".github/scripts/workflow/candidate_oci_snapshot.py"
)
spec = importlib.util.spec_from_file_location("candidate_oci_snapshot", SCRIPT)
oci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oci)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class CandidateOciSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
            }
        ).encode()
        self.descriptor = {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digest(self.manifest),
            "size": len(self.manifest),
            "platform": {"os": "linux", "architecture": "amd64"},
        }
        self.target = {"manifest": digest(self.manifest), "kernel": "not-proven"}
        self.manifest_path = self.root / "manifest"
        self.manifest_path.write_bytes(self.manifest)

    def verify(self, index):
        index_path = self.root / "index"
        index_path.write_bytes(index)
        return oci.verify_snapshot(
            index_path,
            self.manifest_path,
            image_digest=digest(index),
            target=self.target,
        )

    def index(self, descriptors):
        return json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": descriptors,
            }
        ).encode()

    def test_unique_platform_is_bound_to_authenticated_index_and_manifest(self):
        result = self.verify(self.index([self.descriptor]))
        self.assertEqual(result["manifest_digest"], digest(self.manifest))
        self.assertNotIn("kernel", result)

    def test_rejects_authentication_mismatch(self):
        path = self.root / "index"
        path.write_bytes(self.index([self.descriptor]))
        with self.assertRaises(ValueError):
            oci.verify_snapshot(
                path,
                self.manifest_path,
                image_digest="sha256:" + "0" * 64,
                target=self.target,
            )

    def test_rejects_duplicate_platform(self):
        with self.assertRaises(ValueError):
            self.verify(self.index([self.descriptor, self.descriptor]))

    def test_rejects_descriptor_size_or_digest_mismatch(self):
        for changed in (
            {"size": len(self.manifest) + 1},
            {"digest": "sha256:" + "1" * 64},
        ):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.verify(self.index([{**self.descriptor, **changed}]))

    def test_rejects_target_mismatch_and_wrong_platform(self):
        self.target["manifest"] = "sha256:" + "2" * 64
        with self.assertRaises(ValueError):
            self.verify(self.index([self.descriptor]))
        self.target["manifest"] = digest(self.manifest)
        with self.assertRaises(ValueError):
            self.verify(
                self.index(
                    [
                        {
                            **self.descriptor,
                            "platform": {"os": "linux", "architecture": "arm64"},
                        }
                    ]
                )
            )

    def test_rejects_duplicate_keys_invalid_json_and_oversized_files(self):
        for raw in (
            b'{"schemaVersion":2,"schemaVersion":2}',
            b"{",
            b" " * (oci.MAX_DOCUMENT + 1),
        ):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                self.verify(raw)

    def test_direct_manifest_is_bound_to_target(self):
        self.assertEqual(
            self.verify(self.manifest)["manifest_digest"], digest(self.manifest)
        )

    def test_rejects_symlink(self):
        self.manifest_path.unlink()
        self.manifest_path.symlink_to(self.root / "index")
        with self.assertRaises((ValueError, OSError)):
            self.verify(self.index([self.descriptor]))

    def test_rejects_tampered_manifest_and_malformed_other_descriptor(self):
        self.manifest_path.write_bytes(self.manifest + b" ")
        with self.assertRaises(ValueError):
            self.verify(self.index([self.descriptor]))
        self.manifest_path.write_bytes(self.manifest)
        with self.assertRaises(ValueError):
            self.verify(self.index([self.descriptor, {"platform": {"os": "linux"}}]))

    def test_rejects_nested_duplicate_keys(self):
        raw = self.index([self.descriptor]).replace(
            b'"os": "linux"', b'"os": "linux", "os": "linux"'
        )
        with self.assertRaises(ValueError):
            self.verify(raw)

    def test_config_claims_are_bound_to_authenticated_manifest(self):
        config = json.dumps(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {
                    "Labels": {"org.opencontainers.image.version": "45.abcdef012345"}
                },
            }
        ).encode()
        self.config_path = self.root / "config"
        self.config_path.write_bytes(config)
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": digest(config),
                    "size": len(config),
                },
            }
        ).encode()
        self.manifest_path.write_bytes(manifest)
        target = {
            "manifest": digest(manifest),
            "architecture": "x86_64",
            "version": "45.abcdef012345",
        }
        self.assertEqual(
            oci.verify_platform_config(
                self.manifest_path, self.config_path, target=target
            ),
            {
                "config_digest": digest(config),
                "architecture": "x86_64",
                "version": target["version"],
            },
        )
        for altered in (
            {**target, "manifest": "sha256:" + "0" * 64},
            {**target, "architecture": "aarch64"},
            {**target, "version": "45.000000000000"},
        ):
            with self.subTest(target=altered), self.assertRaises(ValueError):
                oci.verify_platform_config(
                    self.manifest_path, self.config_path, target=altered
                )
        self.config_path.write_bytes(config + b" ")
        with self.assertRaises(ValueError):
            oci.verify_platform_config(
                self.manifest_path, self.config_path, target=target
            )

    def test_rejects_untrusted_config_claims_even_with_matching_digest(self):
        config_path = self.root / "config"
        for raw in (
            b'{"os":"linux","architecture":"arm64","config":{"Labels":{"org.opencontainers.image.version":"45.abcdef012345"}}}',
            b'{"os":"linux","os":"linux","architecture":"amd64","config":{"Labels":{"org.opencontainers.image.version":"45.abcdef012345"}}}',
            b'{"os":"linux","architecture":"amd64","config":{"Labels":{"org.opencontainers.image.version":"45.abcdef012345"}},"extra":NaN}',
        ):
            config_path.write_bytes(raw)
            for change in (
                {},
                {"size": len(raw) + 1},
                {"mediaType": "application/other"},
            ):
                descriptor = {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": digest(raw),
                    "size": len(raw),
                } | change
                manifest = json.dumps(
                    {
                        "schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "config": descriptor,
                    }
                ).encode()
                self.manifest_path.write_bytes(manifest)
                target = {
                    "manifest": digest(manifest),
                    "architecture": "x86_64",
                    "version": "45.abcdef012345",
                }
                with (
                    self.subTest(raw=raw, change=change),
                    self.assertRaises(ValueError),
                ):
                    oci.verify_platform_config(
                        self.manifest_path, config_path, target=target
                    )

    def test_rejects_invalid_config_descriptor_for_valid_claims(self):
        config = json.dumps(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": {
                    "Labels": {"org.opencontainers.image.version": "45.abcdef012345"}
                },
            }
        ).encode()
        config_path = self.root / "config"
        config_path.write_bytes(config)
        for change in (
            {"size": True},
            {"size": len(config) + 1},
            {"mediaType": "application/other"},
            {"digest": "sha256:" + "0" * 64},
        ):
            descriptor = {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": digest(config),
                "size": len(config),
            } | change
            manifest = json.dumps(
                {
                    "schemaVersion": 2,
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "config": descriptor,
                }
            ).encode()
            self.manifest_path.write_bytes(manifest)
            target = {
                "manifest": digest(manifest),
                "architecture": "x86_64",
                "version": "45.abcdef012345",
            }
            with self.subTest(change=change), self.assertRaises(ValueError):
                oci.verify_platform_config(
                    self.manifest_path, config_path, target=target
                )

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

import verify


def fixture(
    path,
    *,
    nonce=b"original",
    arch="amd64",
    os_name="linux",
    platform=None,
    corrupt_layer=False,
    bad_descriptor=False,
    nonce_count=1,
    manifest_type="application/vnd.oci.image.manifest.v1+json",
    config_type="application/vnd.oci.image.config.v1+json",
):
    blobs = {}

    def store(data, media_type):
        digest = hashlib.sha256(data).hexdigest()
        blobs["blobs/sha256/" + digest] = data
        return {
            "mediaType": media_type,
            "digest": "sha256:" + digest,
            "size": len(data),
        }

    layer_file = io.BytesIO()
    with tarfile.open(fileobj=layer_file, mode="w:gz") as layer:
        for _ in range(nonce_count):
            member = tarfile.TarInfo("nonce")
            member.size = len(nonce)
            layer.addfile(member, io.BytesIO(nonce))
    layer = store(layer_file.getvalue(), "application/vnd.oci.image.layer.v1.tar+gzip")
    config = store(
        json.dumps({"architecture": arch, "os": os_name}).encode(), config_type
    )
    manifest = store(
        json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": config,
                "layers": [layer],
            }
        ).encode(),
        manifest_type,
    )
    if platform is not None:
        manifest["platform"] = platform
    if bad_descriptor:
        manifest["size"] += 1
    if corrupt_layer:
        blobs["blobs/sha256/" + layer["digest"][7:]] += b"tamper"
    entries = {
        "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
        "index.json": json.dumps(
            {"schemaVersion": 2, "manifests": [manifest]}
        ).encode(),
        **blobs,
    }
    with tarfile.open(path, "w") as archive:
        for name, data in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))


class VerifyTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "image.tar"
        self.expected = hashlib.sha256(b"original").hexdigest()

    def test_valid_image(self):
        fixture(self.path, platform={"os": "linux", "architecture": "amd64"})
        verify.verify(self.path, self.expected)

    def test_tampering_and_wrong_nonce(self):
        for kwargs in (
            {"corrupt_layer": True},
            {"nonce": b"replacement"},
            {"bad_descriptor": True},
        ):
            with self.subTest(kwargs=kwargs):
                fixture(self.path, **kwargs)
                with self.assertRaises(ValueError):
                    verify.verify(self.path, self.expected)

    def test_wrong_config_and_platform(self):
        for kwargs in (
            {"arch": "arm64"},
            {"os_name": "windows"},
            {"platform": {"os": "linux", "architecture": "arm64"}},
            {"platform": {"os": "windows", "architecture": "amd64"}},
        ):
            with self.subTest(kwargs=kwargs):
                fixture(self.path, **kwargs)
                with self.assertRaises(ValueError):
                    verify.verify(self.path, self.expected)

    def test_bad_media_types(self):
        for kwargs in (
            {"manifest_type": "application/bogus"},
            {"config_type": "application/bogus"},
        ):
            with self.subTest(kwargs=kwargs):
                fixture(self.path, **kwargs)
                with self.assertRaises(ValueError):
                    verify.verify(self.path, self.expected)

    def test_nonce_cardinality_and_mismatch_are_distinct(self):
        for count in (0, 2):
            with self.subTest(count=count):
                fixture(self.path, nonce=b"replacement", nonce_count=count)
                with self.assertRaisesRegex(ValueError, "^expected exactly one nonce$"):
                    verify.verify(self.path, self.expected)
        fixture(self.path, nonce=b"replacement")
        with self.assertRaisesRegex(
            ValueError, "^exported nonce does not match measurement$"
        ):
            verify.verify(self.path, self.expected)


if __name__ == "__main__":
    unittest.main()

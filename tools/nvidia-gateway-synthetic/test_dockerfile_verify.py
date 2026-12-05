import gzip
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dockerfile_verify
import verify

CONFIG = {
    "Env": ["PATH=/fixture/bin", "M20_FIXTURE=public"],
    "Entrypoint": ["/fixture-entrypoint", "--synthetic"],
    "Labels": {"org.luminusos.fixture": "gateway-dockerfile"},
    "WorkingDir": "/fixture-work",
    "User": "12345:12345",
}


def fixture(path, *, nonce=b"original", config=None, diff_id=None, bad_layer=False):
    blobs = {}

    def store(data, media):
        digest = hashlib.sha256(data).hexdigest()
        blobs["blobs/sha256/" + digest] = data
        return {"mediaType": media, "digest": "sha256:" + digest, "size": len(data)}

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as layer:
        member = tarfile.TarInfo("nonce")
        member.size = len(nonce)
        layer.addfile(member, io.BytesIO(nonce))
    raw = raw.getvalue()
    layer = store(
        gzip.compress(raw, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip"
    )
    config_desc = store(
        json.dumps(
            {
                "architecture": "amd64",
                "os": "linux",
                "config": CONFIG if config is None else config,
                "rootfs": {
                    "type": "layers",
                    "diff_ids": [
                        diff_id or "sha256:" + hashlib.sha256(raw).hexdigest()
                    ],
                },
            }
        ).encode(),
        "application/vnd.oci.image.config.v1+json",
    )
    manifest = store(
        json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": config_desc,
                "layers": [layer],
            }
        ).encode(),
        "application/vnd.oci.image.manifest.v1+json",
    )
    if bad_layer:
        blobs["blobs/sha256/" + layer["digest"][7:]] += b"bad"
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


class DockerfileVerifierTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "fixture.oci"
        self.expected = hashlib.sha256(b"original").hexdigest()

    def test_accepts_matching_config_layers_and_measurement(self):
        fixture(self.path)
        dockerfile_verify.verify_image(self.path, self.expected)

    def test_rejects_each_changed_config_field(self):
        for key in CONFIG:
            with self.subTest(key=key):
                config = dict(CONFIG)
                config[key] = None
                fixture(self.path, config=config)
                with self.assertRaisesRegex(ValueError, "configuration"):
                    dockerfile_verify.verify_image(self.path, self.expected)

    def test_rejects_wrong_diff_id_and_corrupt_blob(self):
        for kwargs in ({"diff_id": "sha256:" + "0" * 64}, {"bad_layer": True}):
            with self.subTest(kwargs=kwargs):
                fixture(self.path, **kwargs)
                with self.assertRaises(ValueError):
                    dockerfile_verify.verify_image(self.path, self.expected)

    def test_swap_is_specifically_nonce_mismatch(self):
        fixture(self.path, nonce=b"replacement")
        with self.assertRaises(verify.NonceMismatch):
            dockerfile_verify.verify_image(self.path, self.expected)

    def test_path_replacement_does_not_change_verified_snapshot(self):
        fixture(self.path)
        replacement = Path(self.tmp.name) / "replacement.oci"
        fixture(replacement, nonce=b"replacement")
        verify_archive = verify.verify_archive

        def replace_before_nonce_check(archive, expected):
            self.path.unlink()
            replacement.rename(self.path)
            return verify_archive(archive, expected)

        with patch.object(verify, "verify_archive", replace_before_nonce_check):
            dockerfile_verify.verify_image(self.path, self.expected)
